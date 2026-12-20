import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { Sha2 } from "../src/sha2/sha2.ts";
import {
  SHA256_IV,
  SHA256_W_SIZE,
  sha256Compress,
} from "../src/sha2/sha256.ts";
import {
  SHA512_IV,
  SHA512_W_SIZE,
  sha512Compress,
} from "../src/sha2/sha512.ts";
import { hexToBytes } from "./utils.ts";

// SHA-256 and SHA-512 of this package, which the parameter sets with SHA2
// hash with: the Web Cryptography API has them, but only asynchronously.

const HASHES = [
  {
    name: "SHA-256",
    create: () => new Sha2(SHA256_IV, sha256Compress, SHA256_W_SIZE),
    blockLen: 64,
    outputLen: 32,
    // FIPS 180-4: the hash values of "abc" and of the empty string
    abc: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    empty: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  },
  {
    name: "SHA-512",
    create: () => new Sha2(SHA512_IV, sha512Compress, SHA512_W_SIZE),
    blockLen: 128,
    outputLen: 64,
    abc: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    empty: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
      "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
  },
];

async function digest(name: string, data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await globalThis.crypto.subtle.digest(
      name,
      data as Uint8Array<ArrayBuffer>,
    ),
  );
}

// not random, so that a failure can be reproduced
function bytes(size: number, seed: number): Uint8Array {
  const out = new Uint8Array(size);
  let x = seed + 1;
  for (let i = 0; i < size; i++) {
    x = (Math.imul(x, 1103515245) + 12345) | 0;
    out[i] = x >>> 16;
  }
  return out;
}

HASHES.forEach((h) =>
  describe(h.name, () => {
    it("should have the sizes of the hash function", () => {
      const sha = h.create();
      assertEquals(sha.blockLen, h.blockLen);
      assertEquals(sha.outputLen, h.outputLen);
    });

    it("should give the hash values of FIPS 180-4", () => {
      const sha = h.create();
      const out = new Uint8Array(h.outputLen);
      sha.reset().update(new TextEncoder().encode("abc")).digestInto(out);
      assertEquals(out, hexToBytes(h.abc));
      sha.reset().digestInto(out);
      assertEquals(out, hexToBytes(h.empty));
      sha.reset().update(new Uint8Array(0)).digestInto(out);
      assertEquals(out, hexToBytes(h.empty));
    });

    // every length around the ones where the padding takes another block
    it("should hash an input of any length", async () => {
      const sha = h.create();
      const out = new Uint8Array(h.outputLen);
      for (let size = 0; size <= 3 * h.blockLen + 1; size++) {
        const data = bytes(size, size);
        sha.reset().update(data).digestInto(out);
        assertEquals(out, await digest(h.name, data), `${size} octets`);
      }
    });

    it("should hash an input which is given in parts", async () => {
      const sha = h.create();
      const out = new Uint8Array(h.outputLen);
      const data = bytes(5 * h.blockLen + 7, 1);
      const expected = await digest(h.name, data);
      for (const part of [1, 3, h.blockLen - 1, h.blockLen, h.blockLen + 1]) {
        sha.reset();
        for (let pos = 0; pos < data.length; pos += part) {
          sha.update(data.subarray(pos, pos + part));
        }
        sha.digestInto(out);
        assertEquals(out, expected, `parts of ${part} octets`);
      }
      // parts of different lengths, an empty one as well
      sha.reset();
      for (let pos = 0, part = 0; pos < data.length; pos += part++) {
        sha.update(data.subarray(pos, pos + part));
      }
      sha.digestInto(out);
      assertEquals(out, expected);
    });

    it("should hash an input of many blocks", async () => {
      const sha = h.create();
      const out = new Uint8Array(h.outputLen);
      const data = bytes(1_000_003, 2);
      sha.reset().update(data).digestInto(out);
      assertEquals(out, await digest(h.name, data));
    });

    it("should hash an input at an offset of a buffer", async () => {
      const sha = h.create();
      const out = new Uint8Array(h.outputLen);
      const data = bytes(4 * h.blockLen, 3).subarray(5, 3 * h.blockLen);
      sha.reset().update(data).digestInto(out);
      assertEquals(out, await digest(h.name, data));
    });

    // A message which is verified is hashed as it is given, not from a copy.
    it("should hash all the octets, whatever length a subclass reports", async () => {
      class ShortLength extends Uint8Array {
        override get length(): number {
          return 1;
        }
        override get byteLength(): number {
          return 1;
        }
      }
      const sha = h.create();
      const out = new Uint8Array(h.outputLen);
      for (const size of [0, 5, h.blockLen, 2 * h.blockLen + 3]) {
        const data = bytes(size, 10);
        const fake = new ShortLength(size);
        fake.set(data);
        sha.reset().update(fake).digestInto(out);
        assertEquals(out, await digest(h.name, data), `${size} octets`);
      }
    });

    it("should write the first octets of the hash value to a shorter output", async () => {
      const sha = h.create();
      const data = bytes(100, 4);
      const expected = await digest(h.name, data);
      for (const size of [0, 1, 16, 24, h.outputLen - 1]) {
        const out = new Uint8Array(size);
        sha.reset().update(data).digestInto(out);
        assertEquals(out, expected.subarray(0, size));
      }
      // nothing is written after the hash value
      const long = new Uint8Array(h.outputLen + 4).fill(0xa5);
      sha.reset().update(data).digestInto(long);
      assertEquals(long.subarray(0, h.outputLen), expected);
      assertEquals(long.subarray(h.outputLen), new Uint8Array(4).fill(0xa5));
    });

    // as the hash functions of SLH-DSA do with the block of PK.seed
    it("should continue from the state after a number of blocks", async () => {
      const sha = h.create();
      const out = new Uint8Array(h.outputLen);
      const head = bytes(2 * h.blockLen, 5);
      const state = sha.reset().update(head).state.slice();
      for (const size of [0, 22, h.blockLen, 2 * h.blockLen + 9]) {
        const tail = bytes(size, 6);
        const data = new Uint8Array(head.length + size);
        data.set(head);
        data.set(tail, head.length);
        sha.reset(state, head.length).update(tail).digestInto(out);
        assertEquals(out, await digest(h.name, data), `${size} octets`);
      }
    });

    it("should hash again after a hash value was written", async () => {
      const sha = h.create();
      const out = new Uint8Array(h.outputLen);
      const first = bytes(h.blockLen + 1, 7);
      const second = bytes(10, 8);
      sha.reset().update(first).digestInto(out);
      sha.reset().update(second).digestInto(out);
      assertEquals(out, await digest(h.name, second));
      sha.zero();
      sha.reset().update(first).digestInto(out);
      assertEquals(out, await digest(h.name, first));
    });

    it("should leave nothing behind after zero()", () => {
      // deno-lint-ignore no-explicit-any
      const sha = h.create() as any;
      const isZero = (v: ArrayLike<number>) =>
        Array.prototype.every.call(v, (x: number) => x === 0);
      sha.reset().update(bytes(h.blockLen + 5, 9));
      for (const name of ["state", "_w", "_buf"]) {
        assertEquals(isZero(sha[name]), false, name);
      }
      sha.zero();
      for (const name of ["state", "_w", "_buf"]) {
        assertEquals(isZero(sha[name]), true, name);
      }
      assertEquals(sha._pos, 0);
      assertEquals(sha._len, 0);
    });
  })
);
