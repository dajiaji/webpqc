import { assertEquals } from "@std/assert";
import { afterAll, beforeAll, describe, it } from "@std/testing/bdd";

import {
  decodeBase64Url,
  decodePublicBase64Url,
} from "../src/base64url/decode.ts";
import {
  encodeBase64Url,
  encodePublicBase64Url,
} from "../src/base64url/encode.ts";
import { encodedLength } from "../src/base64url/length.ts";
import {
  emulatedBase64,
  type NativeBase64,
  randomBytes,
  referenceEncode,
  replaceNativeBase64,
  withNativeBase64,
} from "./utils.ts";

const ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const encode = (bytes: Uint8Array) => encodeBase64Url(bytes, bytes.length);
const ascii = (s: string) => new TextEncoder().encode(s);

/**
 * A function under test, and what the runtime has to decode and to encode
 * base64 while it is tested: undefined for what the runtime of the tests has.
 */
type Variant<F> = [name: string, f: F, native?: () => NativeBase64];

/**
 * The encoders, which all give the same: the one for what is secret, and the
 * one for what is not, in the runtime of the tests, in a runtime which has
 * no `toBase64`, and in one which has the emulated one.
 */
const ENCODERS: Variant<(bytes: Uint8Array, n: number) => string>[] = [
  ["encodeBase64Url", encodeBase64Url],
  ["encodePublicBase64Url", encodePublicBase64Url],
  [
    "encodePublicBase64Url, in a runtime without toBase64",
    encodePublicBase64Url,
    () => ({}),
  ],
  [
    "encodePublicBase64Url, in a runtime with an emulated toBase64",
    encodePublicBase64Url,
    emulatedBase64,
  ],
];

/** The decoders, which all accept the same: as {@link ENCODERS}. */
const DECODERS: Variant<(encoded: string) => Uint8Array | undefined>[] = [
  ["decodeBase64Url", decodeBase64Url],
  ["decodePublicBase64Url", decodePublicBase64Url],
  [
    "decodePublicBase64Url, in a runtime without fromBase64",
    decodePublicBase64Url,
    () => ({}),
  ],
  [
    "decodePublicBase64Url, in a runtime with an emulated fromBase64",
    decodePublicBase64Url,
    emulatedBase64,
  ],
];

/** Has the tests of a suite run in the runtime of a variant. */
function inRuntime(native: (() => NativeBase64) | undefined): void {
  let restore = () => {};
  beforeAll(() => {
    if (native !== undefined) {
      restore = replaceNativeBase64(native());
    }
  });
  afterAll(() => restore());
}

describe("base64url", () => {
  ENCODERS.forEach(([name, encoder, native]) =>
    describe(name, () => {
      inRuntime(native);
      const encode = (bytes: Uint8Array) => encoder(bytes, bytes.length);
      it("should encode the test vectors of RFC 4648, Section 10", () => {
        // The ones of base64, without the padding.
        assertEquals(encode(ascii("")), "");
        assertEquals(encode(ascii("f")), "Zg");
        assertEquals(encode(ascii("fo")), "Zm8");
        assertEquals(encode(ascii("foo")), "Zm9v");
        assertEquals(encode(ascii("foob")), "Zm9vYg");
        assertEquals(encode(ascii("fooba")), "Zm9vYmE");
        assertEquals(encode(ascii("foobar")), "Zm9vYmFy");
      });

      it("should encode the example of RFC 7515, Appendix C", () => {
        assertEquals(
          encode(new Uint8Array([3, 236, 255, 224, 193])),
          "A-z_4ME",
        );
      });

      it("should map each 6-bit value to its character", () => {
        // The value v in the first, the second, the third and the fourth
        // character of a group.
        for (let v = 0; v < 64; v++) {
          const c = ALPHABET[v];
          assertEquals(encode(new Uint8Array([v << 2, 0, 0])), c + "AAA");
          assertEquals(
            encode(new Uint8Array([v >> 4, (v << 4) & 0xff, 0])),
            "A" + c + "AA",
          );
          assertEquals(
            encode(new Uint8Array([0, v >> 2, (v << 6) & 0xff])),
            "AA" + c + "A",
          );
          assertEquals(encode(new Uint8Array([0, 0, v])), "AAA" + c);
        }
      });

      it("should encode as btoa does, for every length up to 100", () => {
        for (let n = 0; n <= 100; n++) {
          const bytes = randomBytes(n);
          const encoded = encode(bytes);
          assertEquals(encoded, referenceEncode(bytes));
          assertEquals(encoded.length, encodedLength(n));
        }
      });

      it("should encode every value of an octet at every position", () => {
        for (let pos = 0; pos < 3; pos++) {
          for (let b = 0; b < 256; b++) {
            const bytes = new Uint8Array(3);
            bytes[pos] = b;
            assertEquals(encode(bytes), referenceEncode(bytes));
          }
        }
      });

      it("should encode only the first n octets", () => {
        const bytes = ascii("foobar");
        assertEquals(encoder(bytes, 0), "");
        assertEquals(encoder(bytes, 2), "Zm8");
        assertEquals(encoder(bytes, 3), "Zm9v");
      });

      it("should encode long octets", () => {
        const bytes = randomBytes(100000);
        assertEquals(encode(bytes), referenceEncode(bytes));
      });
    })
  );

  DECODERS.forEach(([name, decode, native]) =>
    describe(name, () => {
      inRuntime(native);
      it("should decode the test vectors of RFC 4648, Section 10", () => {
        assertEquals(decode(""), ascii(""));
        assertEquals(decode("Zg"), ascii("f"));
        assertEquals(decode("Zm8"), ascii("fo"));
        assertEquals(decode("Zm9v"), ascii("foo"));
        assertEquals(decode("Zm9vYg"), ascii("foob"));
        assertEquals(decode("Zm9vYmE"), ascii("fooba"));
        assertEquals(decode("Zm9vYmFy"), ascii("foobar"));
      });

      it("should decode the example of RFC 7515, Appendix C", () => {
        assertEquals(
          decode("A-z_4ME"),
          new Uint8Array([3, 236, 255, 224, 193]),
        );
      });

      it("should decode what the encoder gives, for every length up to 100", () => {
        for (let n = 0; n <= 100; n++) {
          const bytes = randomBytes(n);
          assertEquals(decode(encode(bytes)), bytes);
        }
      });

      it("should decode every value of an octet at every position", () => {
        for (let pos = 0; pos < 3; pos++) {
          for (let b = 0; b < 256; b++) {
            const bytes = new Uint8Array(3);
            bytes[pos] = b;
            assertEquals(decode(referenceEncode(bytes)), bytes);
          }
        }
      });

      it("should decode long octets", () => {
        const bytes = randomBytes(100000);
        assertEquals(decode(referenceEncode(bytes)), bytes);
      });

      it("should accept the characters of the alphabet alone", () => {
        // Every UTF-16 code unit, at each position of a group. The ones above
        // 0xff include those whose low octet is a character of the alphabet.
        for (let c = 0; c <= 0xffff; c++) {
          const ch = String.fromCharCode(c);
          const valid = ALPHABET.includes(ch);
          for (const s of [ch + "AAA", "A" + ch + "AA", "AA" + ch + "A"]) {
            assertEquals(decode(s) !== undefined, valid, s);
          }
          // The last character of a group of 4 has no bit to spare.
          assertEquals(decode("AAA" + ch) !== undefined, valid);
        }
      });

      it("should reject a length which no octets encode to", () => {
        for (const s of ["A", "AAAAA", "Zm9vYmFyA", "Z".repeat(4001)]) {
          assertEquals(decode(s), undefined);
        }
      });

      it("should reject padding", () => {
        for (const s of ["Zg==", "Zm8=", "Zg=", "Zm9v=", "Zm9v====", "===="]) {
          assertEquals(decode(s), undefined);
        }
      });

      it("should reject the characters of base64 which base64url replaces", () => {
        assertEquals(decode("A+z_4ME"), undefined);
        assertEquals(decode("A-z/4ME"), undefined);
      });

      it("should reject white space", () => {
        for (
          const s of [
            "Zm9v ",
            " Zm9v",
            "Zm 9v",
            "Zm9v\n",
            "Zm9v\r\n",
            "Zm\t9v",
            "Zm9vYmFy\n",
          ]
        ) {
          assertEquals(decode(s), undefined);
        }
      });

      it("should reject a character which is not ASCII", () => {
        for (const s of ["Zm9é", "Zm9 ", "Zm9\ud83d", "ＡAAA"]) {
          assertEquals(decode(s), undefined);
        }
      });

      it("should reject a last character with a bit which is not of the octets", () => {
        // One octet takes 2 characters, of which the last has 4 bits to spare.
        for (let v = 0; v < 64; v++) {
          const valid = (v & 15) === 0;
          assertEquals(decode("A" + ALPHABET[v]) !== undefined, valid);
          assertEquals(
            decode("AAAAA" + ALPHABET[v]) !== undefined,
            valid,
          );
        }
        // Two octets take 3 characters, of which the last has 2 bits to spare.
        for (let v = 0; v < 64; v++) {
          const valid = (v & 3) === 0;
          assertEquals(decode("AA" + ALPHABET[v]) !== undefined, valid);
          assertEquals(
            decode("AAAAAA" + ALPHABET[v]) !== undefined,
            valid,
          );
        }
        // "Zh" and "Zg" would both be "f" otherwise.
        assertEquals(decode("Zh"), undefined);
        assertEquals(decode("Zm9"), undefined);
      });

      it("should give each octets one encoding alone", () => {
        // Every string of 2 characters: 256 of the 4096 are valid, one for
        // each octet.
        const seen = new Set<number>();
        let valid = 0;
        for (const a of ALPHABET) {
          for (const b of ALPHABET) {
            const bytes = decode(a + b);
            if (bytes !== undefined) {
              valid++;
              seen.add(bytes[0]);
              assertEquals(encode(bytes), a + b);
            }
          }
        }
        assertEquals(valid, 256);
        assertEquals(seen.size, 256);
      });
    })
  );

  describe("encodeBase64Url, for what is secret", () => {
    it("should not encode with toBase64 of the runtime", () => {
      const native = emulatedBase64();
      const bytes = randomBytes(50);
      assertEquals(
        withNativeBase64(native, () => encodeBase64Url(bytes, 50)),
        referenceEncode(bytes),
      );
      assertEquals(native.encoded, []);
    });
  });

  describe("decodeBase64Url, for what is secret", () => {
    it("should not decode with fromBase64 of the runtime", () => {
      const native = emulatedBase64();
      assertEquals(
        withNativeBase64(native, () => decodeBase64Url("Zm9vYg")),
        ascii("foob"),
      );
      assertEquals(native.decoded, []);
    });
  });

  describe("encodePublicBase64Url, for what is not secret", () => {
    it("should encode with toBase64 of the runtime, if it has one", () => {
      const native = emulatedBase64();
      const bytes = randomBytes(50);
      assertEquals(
        withNativeBase64(native, () => encodePublicBase64Url(bytes, 50)),
        referenceEncode(bytes),
      );
      assertEquals(native.encoded, [bytes]);
    });

    it("should not take from toBase64 of the runtime what is not the n octets encoded", () => {
      // It encodes them all.
      const native = emulatedBase64();
      const bytes = ascii("foobar");
      assertEquals(
        withNativeBase64(native, () => [
          encodePublicBase64Url(bytes, 2),
          encodePublicBase64Url(bytes, 3),
          encodePublicBase64Url(bytes, 0),
          encodePublicBase64Url(bytes, 6),
        ]),
        ["Zm8", "Zm9v", "", "Zm9vYmFy"],
      );
      // And it throws for what is not a Uint8Array.
      const other = new Uint8ClampedArray([102, 111]) as unknown as Uint8Array;
      assertEquals(
        withNativeBase64(native, () => encodePublicBase64Url(other, 2)),
        "Zm8",
      );
      assertEquals(encodePublicBase64Url(other, 2), "Zm8");
    });

    it("should encode the first n octets if there are more by the time toBase64 of the runtime reads them", () => {
      // As on a shared buffer which another thread grows: here toBase64
      // itself grows the buffer, before it encodes.
      const emulated = emulatedBase64();
      for (let n = 0; n <= 9; n++) {
        for (let more = 1; more <= 3; more++) {
          const buffer = new (ArrayBuffer as unknown as new (
            length: number,
            options: { maxByteLength: number },
          ) => ArrayBuffer & { resize(length: number): void })(n, {
            maxByteLength: n + more,
          });
          const bytes = new Uint8Array(buffer);
          const first = randomBytes(n);
          bytes.set(first);
          const native: NativeBase64 = {
            toBase64(options) {
              buffer.resize(n + more);
              this.fill(255, n);
              return emulated.toBase64.call(this, options);
            },
          };
          assertEquals(
            withNativeBase64(native, () => encodePublicBase64Url(bytes, n)),
            referenceEncode(first),
          );
          assertEquals(bytes.length, n + more);
        }
      }
    });

    it("should not take toBase64 of Object.prototype for the one of the runtime", () => {
      // In a runtime which has none, where Uint8Array.prototype would
      // inherit it.
      const proto = Object.prototype as Record<string, unknown>;
      const bytes = new Uint8Array([3, 236, 255, 224, 193]);
      for (const value of [true, () => "other", null, "toBase64"]) {
        let encoded: string;
        proto.toBase64 = value;
        try {
          encoded = withNativeBase64({}, () => encodePublicBase64Url(bytes, 5));
        } finally {
          delete proto.toBase64;
        }
        assertEquals(encoded, "A-z_4ME");
      }
    });

    it("should not call a toBase64 of the runtime which is not a function", () => {
      const native = { toBase64: true } as unknown as NativeBase64;
      assertEquals(
        withNativeBase64(
          native,
          () => encodePublicBase64Url(new Uint8Array(3), 3),
        ),
        "AAAA",
      );
    });

    it("should not encode with toBase64 of the octets themselves", () => {
      // One of their own, which is not the one of Uint8Array.prototype.
      const bytes = new Uint8Array(3);
      Object.defineProperty(bytes, "toBase64", { value: () => "other" });
      for (const native of [{}, emulatedBase64()]) {
        assertEquals(
          withNativeBase64(native, () => encodePublicBase64Url(bytes, 3)),
          "AAAA",
        );
      }
      assertEquals(encodePublicBase64Url(bytes, 3), "AAAA");
    });

    it("should encode no octets of an array whose buffer is detached, as nothing", () => {
      // Which toBase64 of a runtime throws for.
      const bytes = new Uint8Array(8);
      structuredClone(bytes.buffer, { transfer: [bytes.buffer] });
      assertEquals(bytes.length, 0);
      assertEquals(encodePublicBase64Url(bytes, 0), "");
      assertEquals(encodeBase64Url(bytes, 0), "");
    });

    it("should take no option of Object.prototype", () => {
      const proto = Object.prototype as Record<string, unknown>;
      const bytes = new Uint8Array([3, 236, 255, 224, 193]);
      proto.alphabet = "base64";
      proto.omitPadding = false;
      try {
        assertEquals(encodePublicBase64Url(bytes, 5), "A-z_4ME");
      } finally {
        delete proto.alphabet;
        delete proto.omitPadding;
      }
    });
  });

  describe("decodePublicBase64Url, for what is not secret", () => {
    it("should decode with fromBase64 of the runtime, if it has one", () => {
      const native = emulatedBase64();
      assertEquals(
        withNativeBase64(native, () => decodePublicBase64Url("Zm9vYg")),
        ascii("foob"),
      );
      assertEquals(native.decoded, ["Zm9vYg"]);
    });

    it("should accept what decodeBase64Url accepts, and nothing else", () => {
      // Every string of up to 4 of these characters, by itself and after a
      // group of 4: ones of the alphabet, the ones of base64, and white
      // space, which fromBase64 of a runtime skips but for the vertical tab.
      const chars = [..."Ag9-_+/= \n", "\v", "é"];
      const strings = [""];
      for (let i = 0, n = 1; n <= 4; n++) {
        for (const end = strings.length; i < end; i++) {
          for (const c of chars) {
            strings.push(strings[i] + c);
          }
        }
      }
      // And each white space which it skips, at every position.
      for (const valid of ["Zg", "Zm8", "Zm9v", "Zm9vYg", "Zm9vYmFy"]) {
        for (const space of "\t\n\f\r ") {
          for (let i = 0; i <= valid.length; i++) {
            strings.push(valid.slice(0, i) + space + valid.slice(i));
            strings.push(valid.slice(0, i) + space + space + valid.slice(i));
          }
        }
      }
      const all = strings.flatMap((tail) => [tail, "Zm9v" + tail]);
      const check = () => {
        for (const s of all) {
          assertEquals(
            decodePublicBase64Url(s),
            decodeBase64Url(s),
            JSON.stringify(s),
          );
        }
      };
      // With what the runtime of the tests has, and with the emulated one.
      check();
      withNativeBase64(emulatedBase64(), check);
    });

    it("should take no option of Object.prototype", () => {
      const proto = Object.prototype as Record<string, unknown>;
      for (
        const [alphabet, lastChunkHandling] of [
          ["base64", "strict"],
          ["base64", "stop-before-partial"],
        ]
      ) {
        proto.alphabet = alphabet;
        proto.lastChunkHandling = lastChunkHandling;
        try {
          assertEquals(
            decodePublicBase64Url("A-z_4ME"),
            new Uint8Array([3, 236, 255, 224, 193]),
          );
          assertEquals(decodePublicBase64Url("A+z/4ME"), undefined);
        } finally {
          delete proto.alphabet;
          delete proto.lastChunkHandling;
        }
      }
    });

    it("should not take fromBase64 of a prototype for the one of the runtime", () => {
      // In a runtime which has none, where Uint8Array, which is a function,
      // would inherit it. One which gives as many octets as the string
      // encodes would be taken for the decoder.
      const expected = new Uint8Array([3, 236, 255, 224, 193]);
      for (const target of [Object.prototype, Function.prototype]) {
        const proto = target as unknown as Record<string, unknown>;
        for (const value of [true, () => new Uint8Array(5), null, "x"]) {
          let decoded: (Uint8Array | undefined)[];
          proto.fromBase64 = value;
          try {
            decoded = withNativeBase64({}, () => [
              decodePublicBase64Url("A-z_4ME"),
              decodePublicBase64Url("A+z/4ME"),
            ]);
          } finally {
            delete proto.fromBase64;
          }
          assertEquals(decoded, [expected, undefined]);
        }
      }
    });

    it("should not call a fromBase64 of the runtime which is not a function", () => {
      const native = { fromBase64: true } as unknown as NativeBase64;
      assertEquals(
        withNativeBase64(native, () => decodePublicBase64Url("Zm9vYg")),
        ascii("foob"),
      );
    });

    it("should reject everything if fromBase64 gives the octets of another string", () => {
      // What it gives is not taken for the octets of the string unless they
      // are as many as the string encodes.
      const native = { fromBase64: () => new Uint8Array(2) };
      for (const s of ["", "AA", "AAAA", "AAAAAA"]) {
        assertEquals(
          withNativeBase64(native, () => decodePublicBase64Url(s)),
          undefined,
        );
      }
      assertEquals(
        withNativeBase64(native, () => decodePublicBase64Url("AAA")),
        new Uint8Array(2),
      );
    });
  });

  describe("encodedLength", () => {
    it("should be the length of the encoding", () => {
      assertEquals(
        [0, 1, 2, 3, 4, 5, 6, 32, 64, 1312, 1952, 2592].map(encodedLength),
        [0, 2, 3, 4, 6, 7, 8, 43, 86, 1750, 2603, 3456],
      );
    });
  });
});
