import { assertEquals, assertThrows } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { x25519 } from "../mod.ts";
import { bytesToHex, hexToBytes } from "./utils.ts";

const P = 2n ** 255n - 19n;

/** The u-coordinate of an integer, which may be 2^255 or more. */
function le(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

const BASE = le(9n);

// The u-coordinates of the points whose order is 1, 2, 4 or 8, on the curve
// and on its twist, which are less than 2^255: 0, 1, the two of order 8,
// p - 1, and what is 0 and 1 modulo p.
const LOW_ORDER = [
  0n,
  1n,
  325606250916557431795983626356110631294008115727848805560023387167927233504n,
  39382357235489614581723060781553021112529911719440698176882885853963445705823n,
  P - 1n,
  P,
  P + 1n,
];

describe("x25519", () => {
  // RFC 7748, Section 5.2
  it("should match the test vectors of RFC 7748", () => {
    assertEquals(
      bytesToHex(x25519(
        hexToBytes(
          "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        ),
        hexToBytes(
          "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        ),
      )),
      "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    );
    // The most significant bit of this u-coordinate is set: it is masked.
    assertEquals(
      bytesToHex(x25519(
        hexToBytes(
          "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        ),
        hexToBytes(
          "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        ),
      )),
      "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
    );
  });

  it("should match the iterated test vectors of RFC 7748", () => {
    let k: Uint8Array = BASE.slice();
    let u: Uint8Array = BASE.slice();
    for (let i = 1; i <= 1000; i++) {
      [k, u] = [x25519(k, u), k];
      if (i === 1) {
        assertEquals(
          bytesToHex(k),
          "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
        );
      }
    }
    assertEquals(
      bytesToHex(k),
      "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
    );
  });

  // RFC 7748, Section 6.1
  it("should match the Diffie-Hellman test vector of RFC 7748", () => {
    const a = hexToBytes(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    );
    const b = hexToBytes(
      "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    );
    const pkA = x25519(a, BASE);
    const pkB = x25519(b, BASE);
    assertEquals(
      bytesToHex(pkA),
      "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    );
    assertEquals(
      bytesToHex(pkB),
      "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    );
    const k =
      "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    assertEquals(bytesToHex(x25519(a, pkB)), k);
    assertEquals(bytesToHex(x25519(b, pkA)), k);
  });

  it("should give zero for a u-coordinate of low order", () => {
    const k = crypto.getRandomValues(new Uint8Array(32));
    for (const n of LOW_ORDER) {
      assertEquals(x25519(k, le(n)), new Uint8Array(32), n.toString(16));
      // and with the bit which is not of the u-coordinate
      assertEquals(
        x25519(k, le(n | (1n << 255n))),
        new Uint8Array(32),
        n.toString(16),
      );
    }
  });

  it("should take a u-coordinate modulo the prime", () => {
    const k = crypto.getRandomValues(new Uint8Array(32));
    // 2^255 - 19 + n is n, for those which fit in 255 bits
    for (const n of [2n, 9n, 18n]) {
      assertEquals(x25519(k, le(P + n)), x25519(k, le(n)), `${n}`);
    }
    // 2^255 - 1 is 18
    assertEquals(x25519(k, new Uint8Array(32).fill(0xff)), x25519(k, le(18n)));
  });

  it("should clamp the scalar", () => {
    const k = crypto.getRandomValues(new Uint8Array(32));
    const u = x25519(crypto.getRandomValues(new Uint8Array(32)), BASE);
    const clamped = k.slice();
    clamped[0] &= 0xf8;
    clamped[31] = (clamped[31] & 0x7f) | 0x40;
    const other = clamped.slice();
    other[0] |= 0x07;
    other[31] ^= 0xc0;
    assertEquals(x25519(k, u), x25519(clamped, u));
    assertEquals(x25519(other, u), x25519(clamped, u));
  });

  it("should not change its arguments", () => {
    const k = crypto.getRandomValues(new Uint8Array(32));
    const u = new Uint8Array(32).fill(0xff);
    const [k0, u0] = [k.slice(), u.slice()];
    x25519(k, u);
    assertEquals(k, k0);
    assertEquals(u, u0);
  });

  it("should throw for what is not 32 octets", () => {
    const ok = new Uint8Array(32);
    for (
      const bad of [
        new Uint8Array(31),
        new Uint8Array(33),
        new Uint8Array(0),
        new Uint8Array(32).buffer,
        Array.from(ok),
        "00".repeat(32),
        undefined,
        null,
      ] as unknown as Uint8Array[]
    ) {
      assertThrows(
        () => x25519(bad, ok),
        Error,
        "k must be a Uint8Array of 32 octets",
      );
      assertThrows(
        () => x25519(ok, bad),
        Error,
        "u must be a Uint8Array of 32 octets",
      );
    }
  });
});
