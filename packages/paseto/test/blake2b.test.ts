import { assertEquals, assertNotEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { blake2b } from "../src/v6/blake2b.ts";
import { bytesToHex, sequence, utf8 } from "./utils.ts";

// BLAKE2b with a key, which "v6.local" derives its keys and authenticates
// with. The known answers are the ones of RFC 7693 and of the reference
// implementation, and ones of `hashlib.blake2b` of Python, for the sizes of
// a key, of a hash and of a message which the others do not have.

/**
 * The hashes of the reference implementation with the key 00, 01, ..., 3f,
 * of 64 octets, for the messages 00, 01, ... of some lengths
 * (blake2b-kat.txt of BLAKE2/BLAKE2).
 */
const REFERENCE: [n: number, hash: string][] = [
  [
    0,
    "10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786" +
    "b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568",
  ],
  [
    1,
    "961f6dd1e4dd30f63901690c512e78e4b45e4742ed197c3c5e45c549fd25f2e4" +
    "187b0bc9fe30492b16b0d0bc4ef9b0f34c7003fac09a5ef1532e69430234cebd",
  ],
  [
    2,
    "da2cfbe2d8409a0f38026113884f84b50156371ae304c4430173d08a99d9fb1b" +
    "983164a3770706d537f49e0c916d9f32b95cc37a95b99d857436f0232c88a965",
  ],
  [
    255,
    "142709d62e28fcccd0af97fad0f8465b971e82201dc51070faa0372aa43e9248" +
    "4be1c1e73ba10906d5d1853db6a4106e0a7bf9800d373d6dee2d46d62ef2a461",
  ],
];

/**
 * The hashes which `hashlib.blake2b` of Python gives: for the key 80, 81,
 * ... of `keySize` octets, and the message 00, 01, ... of `n` octets.
 */
const KNOWN_ANSWERS = [
  {
    keySize: 0,
    size: 64,
    n: 0,
    hash: "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419" +
      "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
  },
  {
    keySize: 0,
    size: 32,
    n: 3,
    hash: "3d8c3d594928271f44aad7a04b177154806867bcf918e1549c0bc16f9da2b09b",
  },
  {
    keySize: 32,
    size: 56,
    n: 53,
    hash: "2227cef96472b37018a5ad085290ee39c6fb6dffec9098dd7fc5f5ef829b3ba5" +
      "1b91bbeba83a8c8fa1d536542ec102e81ac54b239d1a985a",
  },
  {
    keySize: 32,
    size: 32,
    n: 56,
    hash: "426eab16a0181cfa740fa3a3646b2e5b98fbfb240c289f857871b05cadc3b58d",
  },
  {
    keySize: 32,
    size: 32,
    n: 127,
    hash: "b5572f76ecf21cd9c3c919ee24c86f2e32e2e61c49bb41bdb5960c3565818778",
  },
  {
    keySize: 32,
    size: 32,
    n: 128,
    hash: "db67b39300edc6daf4893ef94dc879004e91f1ab8d4fcab4d36dc454497ec561",
  },
  {
    keySize: 32,
    size: 32,
    n: 129,
    hash: "02b0407e1fd634c2f74716434f9d3b3a90db778780729508d9e1bd10f656b62a",
  },
  {
    keySize: 64,
    size: 64,
    n: 255,
    hash: "677cf0ab0a017f7e08879b3e887f0ed70b2ac7a9e0a16c552b45386d6421a756" +
      "63bd6ab29d8affe3e7b4ac88768d29c64658db440162fd41f418bef50c00b527",
  },
  {
    keySize: 64,
    size: 64,
    n: 256,
    hash: "b1d67e3d0b000f36c7da7102a3d1953a648ca2c232651e881f3c0e52b1b3eca7" +
      "0cb9893937fb9e700a8bef59ccd5d5bbf224522d19d5471f1a99d684d51fea7f",
  },
  {
    keySize: 1,
    size: 1,
    n: 257,
    hash: "39",
  },
  {
    keySize: 32,
    size: 56,
    n: 1000,
    hash: "73bcf1f5654e97866afda4b714df6e31a7ecc3bd043dff438d63ff6a6a51afa9" +
      "dcc2ac6f1a3fb6f67131dbac7f933b408e0fd77b0221cf72",
  },
];

describe("blake2b", () => {
  it("should give the hash of RFC 7693, Appendix A", () => {
    assertEquals(
      bytesToHex(blake2b(new Uint8Array(0), utf8("abc"), 64)),
      "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" +
        "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
    );
  });

  REFERENCE.forEach(([n, hash]) =>
    it(`should give the hash of the reference implementation for ${n} octets`, () => {
      assertEquals(bytesToHex(blake2b(sequence(64), sequence(n), 64)), hash);
    })
  );

  KNOWN_ANSWERS.forEach(({ keySize, size, n, hash }) =>
    it(`should give the hash of ${size} octets of ${n} octets, with a key of ${keySize}`, () => {
      assertEquals(
        bytesToHex(blake2b(sequence(keySize, 0x80), sequence(n), size)),
        hash,
      );
    })
  );

  it("should give a hash of the size which is asked for", () => {
    const key = sequence(32, 0x80);
    const msg = utf8("message");
    for (let size = 1; size <= 64; size++) {
      assertEquals(blake2b(key, msg, size).length, size);
    }
    // Which is not the beginning of a longer one: the size is hashed.
    assertNotEquals(
      blake2b(key, msg, 32),
      blake2b(key, msg, 64).subarray(0, 32),
    );
  });

  it("should give another hash for another key or another message", () => {
    const key = sequence(32, 0x80);
    const msg = sequence(200);
    const hash = bytesToHex(blake2b(key, msg, 32));
    for (const i of [0, 15, 31]) {
      const other = key.slice();
      other[i] ^= 1;
      assertNotEquals(bytesToHex(blake2b(other, msg, 32)), hash);
    }
    for (const i of [0, 127, 128, 199]) {
      const other = msg.slice();
      other[i] ^= 1;
      assertNotEquals(bytesToHex(blake2b(key, other, 32)), hash);
    }
    // A key is not a message which comes first.
    assertNotEquals(
      bytesToHex(blake2b(new Uint8Array(0), msg, 32)),
      hash,
    );
  });

  it("should not change the key or the message", () => {
    const key = sequence(32, 0x80);
    const msg = sequence(300);
    blake2b(key, msg, 56);
    assertEquals(key, sequence(32, 0x80));
    assertEquals(msg, sequence(300));
  });

  it("should take a message which is a part of a buffer", () => {
    const buffer = sequence(400);
    const msg = buffer.subarray(100, 300);
    assertEquals(
      blake2b(sequence(32), msg, 32),
      blake2b(sequence(32), msg.slice(), 32),
    );
  });
});
