import { assertEquals, assertNotEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { xchacha20 } from "../src/v6/xchacha20.ts";
import { bytesToHex, hexToBytes, sequence, utf8 } from "./utils.ts";

// XChaCha20, which "v6.local" encrypts with. The known answers are the ones
// of draft-irtf-cfrg-xchacha-03, and ones of an implementation which shares
// nothing with the one under test: HChaCha20 in Python, and ChaCha20 of the
// package "cryptography".

/** The test vector of draft-irtf-cfrg-xchacha-03, Appendix A.3.2. */
const DRAFT = {
  key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
  nonce: "404142434445464748494a4b4c4d4e4f5051525354555658",
  plaintext:
    'The dhole (pronounced "dole") is also known as the Asiatic wild ' +
    "dog, red dog, and whistling dog. It is about the size of a German " +
    "shepherd but looks more like a long-legged fox. This highly " +
    "elusive and skilled jumper is classified with wolves, coyotes, " +
    "jackals, and foxes in the taxonomic family Canidae.",
  ciphertext:
    "4559abba4e48c16102e8bb2c05e6947f50a786de162f9b0b7e592a9b53d0d4e9" +
    "8d8d6410d540a1a6375b26d80dace4fab52384c731acbf16a5923c0c48d3575d" +
    "4d0d2c673b666faa731061277701093a6bf7a158a8864292a41c48e3a9b4c0da" +
    "ece0f8d98d0d7e05b37a307bbb66333164ec9e1b24ea0d6c3ffddcec4f68e744" +
    "3056193a03c810e11344ca06d8ed8a2bfb1e8d48cfa6bc0eb4e2464b74814240" +
    "7c9f431aee769960e15ba8b96890466ef2457599852385c661f752ce20f9da0c" +
    "09ab6b19df74e76a95967446f8d0fd415e7bee2a12a114c20eb5292ae7a349ae" +
    "577820d5520a1f3fb62a17ce6a7e68fa7c79111d8860920bc048ef43fe84486c" +
    "cb87c25f0ae045f0cce1e7989a9aa220a28bdd4827e751a24a6d5c62d790a663" +
    "93b93111c1a55dd7421a10184974c7c5",
};

/**
 * The ciphertexts of the data 07, 08, ... of some lengths, with the key 40,
 * 41, ... and the nonce c0, c1, ...
 */
const KNOWN_ANSWERS: [n: number, ciphertext: string][] = [
  [
    0,
    "",
  ],
  [
    1,
    "b7",
  ],
  [
    63,
    "b769b2e9d44ffa60f0c4d482f840e1477652e35db68fc3fdc9a02acffd4e77f9" +
    "ba2bf60d9969022df000f0ccf0a28898d96f5ad80d5e91644cb465a61f138c",
  ],
  [
    64,
    "b769b2e9d44ffa60f0c4d482f840e1477652e35db68fc3fdc9a02acffd4e77f9" +
    "ba2bf60d9969022df000f0ccf0a28898d96f5ad80d5e91644cb465a61f138c30",
  ],
  [
    65,
    "b769b2e9d44ffa60f0c4d482f840e1477652e35db68fc3fdc9a02acffd4e77f9" +
    "ba2bf60d9969022df000f0ccf0a28898d96f5ad80d5e91644cb465a61f138c30" +
    "1d",
  ],
  [
    128,
    "b769b2e9d44ffa60f0c4d482f840e1477652e35db68fc3fdc9a02acffd4e77f9" +
    "ba2bf60d9969022df000f0ccf0a28898d96f5ad80d5e91644cb465a61f138c30" +
    "1d199ba0b9ba92cb1dda7620cd7c4c3baeda3c7a5084530980f7d52c338c6fcb" +
    "a181d2dafacc310a21872e3830a7793eeaec9ce4af479ec885f7eebcb84e7a7c",
  ],
  [
    200,
    "b769b2e9d44ffa60f0c4d482f840e1477652e35db68fc3fdc9a02acffd4e77f9" +
    "ba2bf60d9969022df000f0ccf0a28898d96f5ad80d5e91644cb465a61f138c30" +
    "1d199ba0b9ba92cb1dda7620cd7c4c3baeda3c7a5084530980f7d52c338c6fcb" +
    "a181d2dafacc310a21872e3830a7793eeaec9ce4af479ec885f7eebcb84e7a7c" +
    "55ea7d2a9a2edaf5f6086b74b258ff63d836f46f3e142c7c90791627a0b21131" +
    "c243c3d38e014dfef7a4fbb65274fa008561d5a18b2a458320b695041224b039" +
    "5ddf17c043e7e452",
  ],
];

describe("xchacha20", () => {
  it("should give the ciphertext of draft-irtf-cfrg-xchacha-03, Appendix A.3.2", () => {
    const plaintext = utf8(DRAFT.plaintext);
    assertEquals(plaintext.length, 304);
    assertEquals(
      bytesToHex(
        xchacha20(hexToBytes(DRAFT.key), hexToBytes(DRAFT.nonce), plaintext),
      ),
      DRAFT.ciphertext,
    );
  });

  it("should give the key stream for zeros", () => {
    // What the plaintext and the ciphertext of the draft differ by.
    const plaintext = utf8(DRAFT.plaintext);
    const ciphertext = hexToBytes(DRAFT.ciphertext);
    const stream = xchacha20(
      hexToBytes(DRAFT.key),
      hexToBytes(DRAFT.nonce),
      new Uint8Array(plaintext.length),
    );
    assertEquals(stream, plaintext.map((b, i) => b ^ ciphertext[i]));
  });

  KNOWN_ANSWERS.forEach(([n, ciphertext]) =>
    it(`should encrypt ${n} octets`, () => {
      assertEquals(
        bytesToHex(
          xchacha20(sequence(32, 0x40), sequence(24, 0xc0), sequence(n, 7)),
        ),
        ciphertext,
      );
    })
  );

  it("should decrypt what it encrypts", () => {
    const key = sequence(32, 1);
    const nonce = sequence(24, 2);
    for (const n of [0, 1, 63, 64, 65, 127, 128, 129, 1000]) {
      const data = sequence(n, 3);
      const ciphertext = xchacha20(key, nonce, data);
      assertEquals(ciphertext.length, n);
      assertEquals(xchacha20(key, nonce, ciphertext), data);
      if (n >= 16) {
        assertNotEquals(ciphertext, data);
      }
    }
  });

  it("should give another key stream for another key or another nonce", () => {
    const key = sequence(32, 1);
    const nonce = sequence(24, 2);
    const stream = bytesToHex(xchacha20(key, nonce, new Uint8Array(64)));
    for (const i of [0, 31]) {
      const other = key.slice();
      other[i] ^= 1;
      assertNotEquals(
        bytesToHex(xchacha20(other, nonce, new Uint8Array(64))),
        stream,
      );
    }
    // Each of the 24 octets of the nonce: the first 16 are for the subkey,
    // and the last 8 for the nonce of ChaCha20.
    for (let i = 0; i < 24; i++) {
      const other = nonce.slice();
      other[i] ^= 1;
      assertNotEquals(
        bytesToHex(xchacha20(key, other, new Uint8Array(64))),
        stream,
      );
    }
  });

  it("should not change the key, the nonce or the data", () => {
    const key = sequence(32, 1);
    const nonce = sequence(24, 2);
    const data = sequence(200, 3);
    const out = xchacha20(key, nonce, data);
    assertEquals(key, sequence(32, 1));
    assertEquals(nonce, sequence(24, 2));
    assertEquals(data, sequence(200, 3));
    // In a new array.
    assertEquals(out.buffer === data.buffer, false);
  });
});
