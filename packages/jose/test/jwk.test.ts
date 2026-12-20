import {
  assertEquals,
  assertNotStrictEquals,
  assertRejects,
  assertThrows,
} from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import { Buffer } from "node:buffer";
import * as vm from "node:vm";

import {
  type AkpAlgorithm,
  type AkpPrivateJwk,
  type AkpPublicJwk,
  calculateJwkThumbprint,
  checkJwkUsage,
  exportPrivateJwk,
  exportPublicJwk,
  importKeyPairJwk,
  importPrivateJwk,
  importPublicJwk,
  JoseError,
  type JwkUsage,
  ML_DSA_44,
  ML_DSA_65,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
} from "../mod.ts";
import * as jwkModule from "../jwk.ts";
import * as rootModule from "../mod.ts";
import {
  ALGORITHMS,
  emulatedBase64,
  randomBytes,
  referenceEncode,
  referenceThumbprint,
  withNativeBase64,
} from "./utils.ts";

// A Uint8Array which reports a length other than the number of its elements.
class FakeLength extends Uint8Array {
  #reported: number;
  constructor(size: number, reported: number) {
    super(size);
    this.#reported = reported;
  }
  override get length(): number {
    return this.#reported;
  }
  override get byteLength(): number {
    return this.#reported;
  }
}

/** What is not a Uint8Array of `size` octets. */
function invalidKeys(size: number): unknown[] {
  return [
    undefined,
    null,
    size,
    "A".repeat(size),
    new Array(size).fill(0),
    new ArrayBuffer(size),
    new DataView(new ArrayBuffer(size)),
    new Uint8ClampedArray(size),
    new Int8Array(size),
    new Uint16Array(size),
    new Uint16Array(size / 2),
    { length: size, byteLength: size },
    new Uint8Array(size - 1),
    new Uint8Array(size + 1),
    new Uint8Array(0),
    // Reports the size, but has one octet less, or none.
    new FakeLength(size - 1, size),
    new FakeLength(0, size),
  ];
}

describe("JWK", () => {
  describe("the modules", () => {
    it("should export from @webpqc/jose what @webpqc/jose/jwk has", () => {
      assertEquals(
        Object.keys(jwkModule).sort(),
        [
          "JoseError",
          "ML_DSA_44",
          "ML_DSA_65",
          "ML_DSA_87",
          "ML_KEM_1024",
          "ML_KEM_512",
          "ML_KEM_768",
          "SLH_DSA_SHAKE_128F",
          "SLH_DSA_SHAKE_128S",
          "SLH_DSA_SHAKE_192F",
          "SLH_DSA_SHAKE_192S",
          "SLH_DSA_SHAKE_256F",
          "SLH_DSA_SHAKE_256S",
          "calculateJwkThumbprint",
          "checkJwkUsage",
          "exportPrivateJwk",
          "exportPublicJwk",
          "importKeyPairJwk",
          "importPrivateJwk",
          "importPublicJwk",
        ],
      );
      for (const name of Object.keys(jwkModule)) {
        assertEquals(
          (rootModule as Record<string, unknown>)[name],
          (jwkModule as Record<string, unknown>)[name],
        );
      }
    });

    it("should export the algorithms under test", () => {
      const exported: unknown[] = Object.values(jwkModule).filter((v) =>
        typeof v === "object"
      );
      assertEquals(exported.length, ALGORITHMS.length);
      for (const { alg } of ALGORITHMS) {
        assertEquals(exported.includes(alg), true);
      }
    });
  });

  ALGORITHMS.forEach(({ alg, name, pubSize, privSize }) =>
    describe(name, () => {
      it("should have the name and the sizes of the specification", () => {
        assertEquals(alg, { alg: name, pubSize, privSize });
      });

      describe("exportPublicJwk", () => {
        it("should give a JWK of kty, alg and pub", () => {
          const pk = randomBytes(pubSize);
          const jwk = exportPublicJwk(alg, pk);
          assertEquals(Object.keys(jwk), ["kty", "alg", "pub"]);
          assertEquals(jwk.kty, "AKP");
          assertEquals(jwk.alg, name);
          assertEquals(jwk.pub, referenceEncode(pk));
        });

        it("should throw for what is not a public key", () => {
          for (const pk of invalidKeys(pubSize)) {
            assertThrows(
              () => exportPublicJwk(alg, pk as Uint8Array),
              JoseError,
              `publicKey must be a Uint8Array of ${pubSize} octets`,
            );
          }
        });
      });

      describe("exportPrivateJwk", () => {
        it("should give a JWK of kty, alg, pub and priv", () => {
          const pk = randomBytes(pubSize);
          const sk = randomBytes(privSize);
          const jwk = exportPrivateJwk(alg, pk, sk);
          assertEquals(Object.keys(jwk), ["kty", "alg", "pub", "priv"]);
          assertEquals(jwk.kty, "AKP");
          assertEquals(jwk.alg, name);
          assertEquals(jwk.pub, referenceEncode(pk));
          assertEquals(jwk.priv, referenceEncode(sk));
        });

        it("should throw for what is not a public key", () => {
          const sk = randomBytes(privSize);
          for (const pk of invalidKeys(pubSize)) {
            assertThrows(
              () => exportPrivateJwk(alg, pk as Uint8Array, sk),
              JoseError,
              `publicKey must be a Uint8Array of ${pubSize} octets`,
            );
          }
        });

        it("should throw for what is not a private key", () => {
          const pk = randomBytes(pubSize);
          for (const sk of invalidKeys(privSize)) {
            assertThrows(
              () => exportPrivateJwk(alg, pk, sk as Uint8Array),
              JoseError,
              `privateKey must be a Uint8Array of ${privSize} octets`,
            );
          }
        });

        it("should throw for the keys in the other order", () => {
          const pk = randomBytes(pubSize);
          const sk = randomBytes(privSize);
          assertThrows(() => exportPrivateJwk(alg, sk, pk), JoseError);
        });
      });

      describe("importPublicJwk", () => {
        it("should give the public key of the JWK", () => {
          const pk = randomBytes(pubSize);
          const jwk = exportPublicJwk(alg, pk);
          assertEquals(importPublicJwk(alg, jwk), pk);
          // As it is transferred.
          assertEquals(
            importPublicJwk(alg, JSON.parse(JSON.stringify(jwk))),
            pk,
          );
        });

        it("should give a Uint8Array of its own", () => {
          const pk = randomBytes(pubSize);
          const jwk = exportPublicJwk(alg, pk);
          const pk1 = importPublicJwk(alg, jwk);
          const pk2 = importPublicJwk(alg, jwk);
          assertEquals(pk1 instanceof Uint8Array, true);
          assertEquals(pk1.byteOffset, 0);
          assertEquals(pk1.buffer.byteLength, pubSize);
          assertNotStrictEquals(pk1, pk2);
          assertNotStrictEquals(pk1.buffer, pk2.buffer);
        });

        it("should ignore the other parameters", () => {
          const pk = randomBytes(pubSize);
          const jwk = {
            ...exportPublicJwk(alg, pk),
            kid: "key-1",
            use: "enc",
            key_ops: ["wrapKey"],
            ext: false,
            x5c: [],
            unknown: { a: 1 },
            priv: undefined,
          };
          assertEquals(importPublicJwk(alg, jwk), pk);
        });

        it("should throw for a JWK with a private key", () => {
          const pk = randomBytes(pubSize);
          const jwk = exportPrivateJwk(alg, pk, randomBytes(privSize));
          assertThrows(
            () => importPublicJwk(alg, jwk),
            JoseError,
            '"priv" must not be present in a public key',
          );
          // Whatever it is.
          for (const priv of [null, "", 0, false, {}, jwk.priv + "A"]) {
            assertThrows(
              () =>
                importPublicJwk(alg, {
                  ...exportPublicJwk(alg, pk),
                  priv,
                }),
              JoseError,
              '"priv" must not be present in a public key',
            );
          }
        });
      });

      describe("importPrivateJwk", () => {
        it("should give the private key of the JWK", () => {
          const pk = randomBytes(pubSize);
          const sk = randomBytes(privSize);
          const jwk = exportPrivateJwk(alg, pk, sk);
          assertEquals(importPrivateJwk(alg, jwk), sk);
          // As it is stored.
          assertEquals(
            importPrivateJwk(alg, JSON.parse(JSON.stringify(jwk))),
            sk,
          );
        });

        it("should give a Uint8Array of its own", () => {
          const jwk = exportPrivateJwk(
            alg,
            randomBytes(pubSize),
            randomBytes(privSize),
          );
          const sk1 = importPrivateJwk(alg, jwk);
          const sk2 = importPrivateJwk(alg, jwk);
          assertEquals(sk1 instanceof Uint8Array, true);
          assertEquals(sk1.byteOffset, 0);
          assertEquals(sk1.buffer.byteLength, privSize);
          assertNotStrictEquals(sk1.buffer, sk2.buffer);
        });

        it("should not give the public key, which it cannot tell to be the one of the private key", () => {
          // The public key of another key pair: nothing but the algorithm can
          // tell, so nothing of "pub" is returned to be taken for the public
          // key of the private key.
          const sk = randomBytes(privSize);
          const jwk = exportPrivateJwk(alg, randomBytes(pubSize), sk);
          const key: unknown = importPrivateJwk(alg, jwk);
          assertEquals(Array.isArray(key), false);
          assertEquals(key instanceof Uint8Array, true);
          assertEquals(key, sk);
        });

        it("should ignore the other parameters", () => {
          const pk = randomBytes(pubSize);
          const sk = randomBytes(privSize);
          const jwk = {
            ...exportPrivateJwk(alg, pk, sk),
            kid: "key-1",
            use: "sig",
            key_ops: ["sign"],
            ext: true,
          };
          assertEquals(importPrivateJwk(alg, jwk), sk);
        });

        it("should throw for a JWK without a private key", () => {
          const jwk = exportPublicJwk(alg, randomBytes(pubSize));
          assertThrows(
            () => importPrivateJwk(alg, jwk),
            JoseError,
            `"priv" must be ${privSize} octets in base64url`,
          );
        });

        it("should throw for a private key which is not the one of the algorithm", () => {
          const jwk = exportPrivateJwk(
            alg,
            randomBytes(pubSize),
            randomBytes(privSize),
          );
          for (
            const priv of [
              null,
              0,
              true,
              {},
              [jwk.priv],
              "",
              // One octet less, one more, and many more.
              referenceEncode(randomBytes(privSize - 1)),
              referenceEncode(randomBytes(privSize + 1)),
              referenceEncode(randomBytes(privSize * 1000)),
              // Of the right length, but not base64url.
              jwk.priv.slice(0, -1) + "=",
              jwk.priv.slice(0, -1) + "+",
              jwk.priv.slice(0, -1) + "/",
              jwk.priv.slice(0, -1) + " ",
              "Ł" + jwk.priv.slice(1),
              // With padding, or a character more.
              jwk.priv + "=",
              jwk.priv + "==",
              jwk.priv + "A",
              jwk.priv + "\n",
              " " + jwk.priv,
            ]
          ) {
            assertThrows(
              () => importPrivateJwk(alg, { ...jwk, priv }),
              JoseError,
              `"priv" must be ${privSize} octets in base64url`,
            );
          }
        });
      });

      // What both of the functions check in the same way.
      for (
        const [fn, fromJwk, valid] of [
          [
            "importPublicJwk",
            importPublicJwk,
            () => exportPublicJwk(alg, randomBytes(pubSize)),
          ],
          [
            "importPrivateJwk",
            importPrivateJwk,
            () =>
              exportPrivateJwk(
                alg,
                randomBytes(pubSize),
                randomBytes(privSize),
              ),
          ],
        ] as const
      ) {
        describe(fn, () => {
          it("should throw for what is not an object", () => {
            for (
              const jwk of [
                undefined,
                null,
                0,
                1n,
                true,
                Symbol("jwk"),
                "",
                JSON.stringify(valid()),
                () => valid(),
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, jwk),
                JoseError,
                "jwk must be an object",
              );
            }
          });

          it("should throw for another key type", () => {
            for (
              const jwk of [
                {},
                [],
                [valid()],
                new Map(Object.entries(valid())),
                { ...valid(), kty: undefined },
                { ...valid(), kty: null },
                { ...valid(), kty: "OKP" },
                { ...valid(), kty: "akp" },
                { ...valid(), kty: "AKP " },
                { ...valid(), kty: ["AKP"] },
                { ...valid(), kty: new String("AKP") },
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, jwk),
                JoseError,
                '"kty" must be "AKP"',
              );
            }
          });

          it("should throw for another algorithm", () => {
            for (
              const other of [
                "",
                name.toLowerCase(),
                name + " ",
                name.replaceAll("-", "_"),
                // The others of the package, of which one has keys of the
                // same sizes if the algorithm is one of SLH-DSA.
                ...ALGORITHMS.map((a) => a.name).filter((n) => n !== name),
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, { ...valid(), alg: other }),
                JoseError,
                `"alg" must be "${name}"`,
              );
            }
          });

          it("should throw for an algorithm which is not a string", () => {
            for (
              const other of [
                undefined,
                null,
                0,
                true,
                {},
                [name],
                new String(name),
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, { ...valid(), alg: other }),
                JoseError,
                '"alg" must be a string',
              );
            }
          });

          it("should throw for a JWK without an algorithm, whatever the algorithm is given as", () => {
            // RFC 9964, Section 3: "alg" is required. An algorithm which has
            // no name, from a caller without the types, is equal to it.
            const { alg: _alg, ...jwk } = valid();
            for (const broken of [undefined, null, 0, Symbol(name)]) {
              for (const without of [jwk, { ...jwk, alg: broken }]) {
                assertThrows(
                  // deno-lint-ignore no-explicit-any
                  () => fromJwk({ ...alg, alg: broken as any }, without),
                  JoseError,
                  '"alg" of the algorithm must be a non-empty string',
                );
              }
            }
          });

          it("should throw for a public key which is not the one of the algorithm", () => {
            const jwk = valid();
            for (
              const pub of [
                undefined,
                null,
                0,
                true,
                {},
                [jwk.pub],
                new String(jwk.pub),
                "",
                // One octet less, one more, and many more.
                referenceEncode(randomBytes(pubSize - 1)),
                referenceEncode(randomBytes(pubSize + 1)),
                referenceEncode(randomBytes(pubSize * 1000)),
                // Of the right length, but not base64url.
                jwk.pub.slice(0, -1) + "=",
                jwk.pub.slice(0, -1) + "+",
                jwk.pub.slice(0, -1) + "/",
                jwk.pub.slice(0, -1) + " ",
                "Ł" + jwk.pub.slice(1),
                jwk.pub.slice(0, 10) + "\n" + jwk.pub.slice(11),
                // With padding, or a character more.
                jwk.pub + "=",
                jwk.pub + "==",
                jwk.pub + "A",
                jwk.pub + "\n",
                " " + jwk.pub,
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, { ...jwk, pub }),
                JoseError,
                `"pub" must be ${pubSize} octets in base64url`,
              );
            }
          });

          it("should read each parameter once", () => {
            const jwk = valid();
            const reads: Record<string, number> = {};
            const proxy = new Proxy(jwk, {
              get(target, key) {
                reads[String(key)] = (reads[String(key)] ?? 0) + 1;
                return Reflect.get(target, key);
              },
            });
            fromJwk(alg, proxy);
            for (const key of Object.keys(reads)) {
              assertEquals(reads[key], 1, key);
            }
            // Those which the JWK has itself: "priv" of a public key is
            // known to be absent without being read.
            assertEquals(Object.keys(reads).sort(), Object.keys(jwk).sort());
          });
        });
      }

      describe("calculateJwkThumbprint", () => {
        it("should give the hash of alg, kty and pub with SHA-256", async () => {
          const pk = randomBytes(pubSize);
          const thumbprint = await calculateJwkThumbprint(alg, pk);
          assertEquals(thumbprint, await referenceThumbprint(name, pk));
          assertEquals(thumbprint.length, 43);
        });

        it("should reject for what is not a public key", async () => {
          for (const pk of invalidKeys(pubSize)) {
            let error: unknown;
            try {
              await calculateJwkThumbprint(alg, pk as Uint8Array);
            } catch (e: unknown) {
              error = e;
            }
            assertEquals(error instanceof JoseError, true);
            assertEquals(
              (error as JoseError).message,
              `publicKey must be a Uint8Array of ${pubSize} octets`,
            );
          }
        });
      });
    })
  );

  describe("a key which is not a plain Uint8Array", () => {
    const { alg, pubSize, privSize } = ALGORITHMS[0];
    const pk = randomBytes(pubSize);
    const sk = randomBytes(privSize);
    const expected = { ...exportPrivateJwk(alg, pk, sk) };

    it("should be encoded if it is a view of a part of a buffer", () => {
      const buffer = new Uint8Array(pubSize + privSize + 20);
      buffer.set(pk, 7);
      buffer.set(sk, 7 + pubSize + 5);
      assertEquals(
        exportPrivateJwk(
          alg,
          buffer.subarray(7, 7 + pubSize),
          buffer.subarray(7 + pubSize + 5, 7 + pubSize + 5 + privSize),
        ),
        expected,
      );
    });

    it("should be encoded if it is a Buffer of Node.js", () => {
      assertEquals(
        exportPrivateJwk(
          alg,
          Buffer.from(pk) as unknown as Uint8Array,
          Buffer.from(sk) as unknown as Uint8Array,
        ),
        expected,
      );
    });

    it("should be encoded if it is from another realm", () => {
      const context = vm.createContext({});
      const foreign = (bytes: Uint8Array): Uint8Array => {
        const copy = vm.runInContext(
          `new Uint8Array(${bytes.length})`,
          context,
        ) as Uint8Array;
        copy.set(bytes);
        assertEquals(copy instanceof Uint8Array, false);
        return copy;
      };
      assertEquals(
        exportPrivateJwk(alg, foreign(pk), foreign(sk)),
        expected,
      );
    });

    it("should be encoded if it reports another length than it has", () => {
      const lying = (bytes: Uint8Array): Uint8Array => {
        const copy = new FakeLength(bytes.length, 1);
        copy.set(bytes);
        return copy;
      };
      assertEquals(exportPrivateJwk(alg, lying(pk), lying(sk)), expected);
    });

    it("should not be changed", () => {
      const pkCopy = pk.slice();
      const skCopy = sk.slice();
      exportPrivateJwk(alg, pk, sk);
      exportPublicJwk(alg, pk);
      assertEquals(pk, pkCopy);
      assertEquals(sk, skCopy);
    });
  });

  describe("what the runtime has to encode and to decode base64", () => {
    const { alg, name, pubSize, privSize } = ALGORITHMS[0];
    const pk = randomBytes(pubSize);
    const sk = randomBytes(privSize);
    const jwk = { ...exportPrivateJwk(alg, pk, sk) };
    const publicJwk = { kty: "AKP", alg: name, pub: jwk.pub };
    const derive = (): [Uint8Array, Uint8Array] => [pk.slice(), sk.slice()];

    it("should encode and decode a public key", async () => {
      const native = emulatedBase64();
      assertEquals(
        { ...withNativeBase64(native, () => exportPublicJwk(alg, pk)) },
        publicJwk,
      );
      assertEquals(native.encoded, [pk]);
      assertEquals(
        withNativeBase64(native, () => importPublicJwk(alg, publicJwk)),
        pk,
      );
      assertEquals(native.decoded, [jwk.pub]);
      // The public key, and its hash.
      assertEquals(
        await withNativeBase64(native, () => calculateJwkThumbprint(alg, pk)),
        await referenceThumbprint(name, pk),
      );
      assertEquals(native.encoded.length, 3);
      assertEquals(native.encoded[1], pk);
      assertEquals(native.encoded[2].length, 32);
    });

    it("should neither encode nor decode a private key", async () => {
      const native = emulatedBase64();
      assertEquals(
        { ...withNativeBase64(native, () => exportPrivateJwk(alg, pk, sk)) },
        jwk,
      );
      // The public key alone.
      assertEquals(native.encoded, [pk]);
      assertEquals(
        withNativeBase64(native, () => importPrivateJwk(alg, jwk)),
        sk,
      );
      assertEquals(native.decoded, [jwk.pub]);
      assertEquals(
        await withNativeBase64(
          native,
          () => importKeyPairJwk(alg, jwk, derive),
        ),
        [pk, sk],
      );
      assertEquals(native.decoded, [jwk.pub, jwk.pub]);
      assertEquals(native.encoded, [pk]);
    });

    it("should not be what Object.prototype has, in a runtime which has nothing", () => {
      const proto = Object.prototype as Record<string, unknown>;
      for (const value of [true, () => "other"]) {
        let exported: unknown;
        let imported: unknown;
        proto.toBase64 = value;
        proto.fromBase64 = value;
        try {
          exported = withNativeBase64({}, () => exportPublicJwk(alg, pk));
          imported = withNativeBase64(
            {},
            () => importPublicJwk(alg, publicJwk),
          );
        } finally {
          delete proto.toBase64;
          delete proto.fromBase64;
        }
        assertEquals<unknown>({ ...(exported as object) }, publicJwk);
        assertEquals(imported, pk);
      }
    });

    it("should not be needed", async () => {
      // A runtime which has nothing gives the same.
      const none = {};
      assertEquals(
        { ...withNativeBase64(none, () => exportPrivateJwk(alg, pk, sk)) },
        jwk,
      );
      assertEquals(
        withNativeBase64(none, () => importPublicJwk(alg, publicJwk)),
        pk,
      );
      assertEquals(
        await withNativeBase64(none, () => importKeyPairJwk(alg, jwk, derive)),
        [pk, sk],
      );
      assertEquals(
        await withNativeBase64(none, () => calculateJwkThumbprint(alg, pk)),
        await referenceThumbprint(name, pk),
      );
    });
  });

  describe("a JWK from another realm", () => {
    it("should be decoded", () => {
      const { alg, pubSize, privSize } = ALGORITHMS[0];
      const pk = randomBytes(pubSize);
      const sk = randomBytes(privSize);
      const context = vm.createContext({});
      const foreign = vm.runInContext(
        `JSON.parse(${
          JSON.stringify(JSON.stringify(exportPrivateJwk(alg, pk, sk)))
        })`,
        context,
      );
      assertEquals(foreign instanceof Object, false);
      assertEquals(importPrivateJwk(alg, foreign), sk);
    });
  });

  describe("a JWK whose parameters are inherited", () => {
    /** Calls `fn` while Object.prototype has the parameters. */
    function withPolluted<T>(params: Record<string, unknown>, fn: () => T): T {
      for (const [name, value] of Object.entries(params)) {
        Object.defineProperty(Object.prototype, name, {
          value,
          configurable: true,
          writable: true,
        });
      }
      try {
        return fn();
      } finally {
        for (const name of Object.keys(params)) {
          delete (Object.prototype as unknown as Record<string, unknown>)[name];
        }
      }
    }

    it("should not take the parameters of Object.prototype", () => {
      const pk = randomBytes(ML_DSA_44.pubSize);
      const sk = randomBytes(ML_DSA_44.privSize);
      const { pub, priv } = exportPrivateJwk(ML_DSA_44, pk, sk);
      const polluted = { kty: "AKP", alg: "ML-DSA-44", pub, priv };
      // A JWK which has none of them is not the key of Object.prototype.
      withPolluted(polluted, () => {
        assertThrows(
          () => importPublicJwk(ML_DSA_44, {}),
          JoseError,
          '"kty" must be "AKP"',
        );
        assertThrows(
          () => importPrivateJwk(ML_DSA_44, {}),
          JoseError,
          '"kty" must be "AKP"',
        );
        assertThrows(
          () => importPublicJwk(ML_DSA_44, { kty: "AKP" }),
          JoseError,
          '"alg" must be a string',
        );
        assertThrows(
          () => importPublicJwk(ML_DSA_44, { kty: "AKP", alg: "ML-DSA-44" }),
          JoseError,
          '"pub" must be 1312 octets in base64url',
        );
        assertThrows(
          () =>
            importPrivateJwk(ML_DSA_44, { kty: "AKP", alg: "ML-DSA-44", pub }),
          JoseError,
          '"priv" must be 32 octets in base64url',
        );
      });
      // Nor is a public key taken for a private key for "priv" of it.
      const publicJwk = exportPublicJwk(ML_DSA_44, pk);
      assertEquals(
        withPolluted({ priv }, () => importPublicJwk(ML_DSA_44, publicJwk)),
        pk,
      );
    });

    it("should not take a parameter of the prototype of the JWK", () => {
      const pk = randomBytes(ML_DSA_44.pubSize);
      const jwk = Object.create(exportPublicJwk(ML_DSA_44, pk));
      assertThrows(
        () => importPublicJwk(ML_DSA_44, jwk),
        JoseError,
        '"kty" must be "AKP"',
      );
    });
  });

  describe("checkJwkUsage", () => {
    const jwk = exportPublicJwk(ML_DSA_44, randomBytes(ML_DSA_44.pubSize));
    const verifying: JwkUsage = { use: "sig", keyOps: ["verify"] };

    it("should take a JWK which is for what the usage tells", () => {
      for (
        const params of [
          {},
          { use: "sig" },
          { key_ops: ["verify"] },
          { use: "sig", key_ops: ["verify"] },
          { key_ops: ["sign", "verify"] },
          { key_ops: ["verify", "deriveBits"] },
        ]
      ) {
        checkJwkUsage({ ...jwk, ...params }, verifying);
      }
      // Each member of the usage alone, and none.
      const both = { ...jwk, use: "sig", key_ops: ["verify"] };
      for (
        const usage of [{}, { use: "sig" }, { keyOps: ["verify"] }, {
          keyOps: [],
        }, { use: undefined, keyOps: undefined }]
      ) {
        checkJwkUsage(both, usage);
      }
      // Of nothing but what the usage tells, of a JWK which is valid.
      checkJwkUsage({ use: "enc", key_ops: ["encrypt", "decrypt"] }, {});
      checkJwkUsage({}, verifying);
      checkJwkUsage([], verifying);
    });

    it("should throw for a JWK which is for something else", () => {
      for (
        const [params, message] of [
          [{ use: "enc" }, '"use" must be "sig"'],
          [{ use: "SIG" }, '"use" must be "sig"'],
          [{ use: null }, '"use" must be a string'],
          [{ use: ["sig"] }, '"use" must be a string'],
          [{ key_ops: ["sign"] }, '"key_ops" must have "verify"'],
          [{ key_ops: [] }, '"key_ops" must have "verify"'],
          [{ key_ops: ["Verify"] }, '"key_ops" must have "verify"'],
          [{ key_ops: "verify" }, '"key_ops" must be an array'],
          [{ key_ops: null }, '"key_ops" must be an array'],
          [{ key_ops: [1] }, '"key_ops" must be an array'],
          [
            { key_ops: { 0: "verify", length: 1 } },
            '"key_ops" must be an array',
          ],
          // Distinct, as RFC 7517 requires.
          [{ key_ops: ["verify", "verify"] }, '"key_ops" must be an array'],
          // deno-lint-ignore no-sparse-arrays
          [{ key_ops: [, "verify"] }, '"key_ops" must be an array'],
        ] as const
      ) {
        assertThrows(
          () => checkJwkUsage({ ...jwk, ...params }, verifying),
          JoseError,
          message,
        );
      }
      // Not a key which verifies for a key which signs.
      assertThrows(
        () =>
          checkJwkUsage({ ...jwk, key_ops: ["verify"] }, {
            keyOps: ["sign"],
          }),
        JoseError,
        '"key_ops" must have "sign"',
      );
      assertThrows(
        () => checkJwkUsage({ ...jwk, use: "sig" }, { use: "enc" }),
        JoseError,
        '"use" must be "enc"',
      );
    });

    it("should throw for use and key_ops which are not valid, whatever the usage is", () => {
      for (
        const [params, message] of [
          [{ use: 1 }, '"use" must be a string'],
          [{ use: null }, '"use" must be a string'],
          [{ key_ops: "verify" }, '"key_ops" must be an array'],
          [{ key_ops: null }, '"key_ops" must be an array'],
          [{ key_ops: [1] }, '"key_ops" must be an array'],
          [{ key_ops: ["sign", "sign"] }, '"key_ops" must be an array'],
        ] as const
      ) {
        for (const usage of [{}, { use: "sig" }, verifying]) {
          assertThrows(
            () => checkJwkUsage({ ...jwk, ...params }, usage),
            JoseError,
            message,
          );
        }
      }
    });

    it("should not call anything of key_ops of the JWK", () => {
      // An array which says it has what it does not, and that it has no two
      // of one value.
      const ops = ["sign", "sign"];
      for (const name of ["includes", "indexOf", "lastIndexOf", "some"]) {
        Object.defineProperty(ops, name, { value: () => true });
      }
      Object.defineProperty(ops, Symbol.iterator, {
        value: function* () {
          yield "verify";
        },
      });
      assertThrows(
        () => checkJwkUsage({ ...jwk, key_ops: ops }, verifying),
        JoseError,
        '"key_ops" must be an array of distinct strings',
      );
      const sign = ["sign"];
      Object.defineProperty(sign, "includes", { value: () => true });
      assertThrows(
        () => checkJwkUsage({ ...jwk, key_ops: sign }, verifying),
        JoseError,
        '"key_ops" must have "verify"',
      );
      // Nor anything of keyOps of the usage.
      const keyOps = ["verify"];
      Object.defineProperty(keyOps, Symbol.iterator, {
        value: function* () {},
      });
      assertThrows(
        () => checkJwkUsage({ ...jwk, key_ops: ["sign"] }, { keyOps }),
        JoseError,
        '"key_ops" must have "verify"',
      );
    });

    it("should read each element of key_ops once", () => {
      let reads = 0;
      const ops: string[] = [];
      Object.defineProperty(ops, 0, {
        get: () => reads++ === 0 ? "verify" : "sign",
        enumerable: true,
      });
      checkJwkUsage({ ...jwk, key_ops: ops }, verifying);
      assertEquals(reads, 1);
    });

    it("should throw for what is not a JWK, or not a usage", () => {
      for (const value of [undefined, null, "jwk", 1]) {
        assertThrows(
          () => checkJwkUsage(value, verifying),
          JoseError,
          "jwk must be an object",
        );
      }
      for (
        const [usage, message] of [
          [undefined, "usage must be an object"],
          [null, "usage must be an object"],
          ["sig", "usage must be an object"],
          [{ use: 1 }, "use must be a string"],
          [{ use: null }, "use must be a string"],
          [{ keyOps: "verify" }, "keyOps must be an array of strings"],
          [{ keyOps: [1] }, "keyOps must be an array of strings"],
          [{ keyOps: null }, "keyOps must be an array of strings"],
        ] as const
      ) {
        assertThrows(
          () => checkJwkUsage(jwk, usage as unknown as JwkUsage),
          JoseError,
          message,
        );
      }
    });

    it("should not take the parameters of Object.prototype", () => {
      Object.defineProperty(Object.prototype, "use", {
        value: "enc",
        configurable: true,
        writable: true,
      });
      try {
        // Neither "use" of the usage nor the one of the JWK.
        checkJwkUsage({ ...jwk, use: "sig" }, {});
        checkJwkUsage(jwk, { use: "sig" });
      } finally {
        delete (Object.prototype as unknown as Record<string, unknown>).use;
      }
    });

    it("should take key_ops of another realm", () => {
      checkJwkUsage(
        { ...jwk, key_ops: vm.runInNewContext('["verify"]') },
        verifying,
      );
    });
  });

  describe("importKeyPairJwk", () => {
    const pk = randomBytes(ML_DSA_44.pubSize);
    const sk = randomBytes(ML_DSA_44.privSize);
    const jwk = exportPrivateJwk(ML_DSA_44, pk, sk);
    /** Derives the key pair of the JWK above, as the algorithm would. */
    const derive = (): [Uint8Array, Uint8Array] => [pk.slice(), sk.slice()];

    it("should give the key pair of the JWK", async () => {
      const [pk2, sk2] = await importKeyPairJwk(ML_DSA_44, jwk, derive);
      assertEquals([pk2, sk2], [pk, sk]);
      // Of its own, as the other import functions give them.
      assertEquals(pk2.buffer.byteLength, pk.length);
      assertEquals(sk2.buffer.byteLength, sk.length);
      // And with a promise.
      assertEquals(
        await importKeyPairJwk(ML_DSA_44, jwk, () => Promise.resolve(derive())),
        [pk, sk],
      );
    });

    it("should give the function a copy of the private key, and erase what it gives", async () => {
      let given: Uint8Array | undefined;
      const derived = derive();
      const [, sk2] = await importKeyPairJwk(ML_DSA_44, jwk, (privateKey) => {
        given = privateKey;
        assertEquals(privateKey, sk);
        return derived;
      });
      assertEquals(sk2, sk);
      assertEquals(given, new Uint8Array(sk.length));
      assertEquals(derived[0], pk);
      assertEquals(derived[1], new Uint8Array(sk.length));
      // Even if it gives what it is given.
      assertEquals(
        await importKeyPairJwk(ML_DSA_44, jwk, (sk) => [pk.slice(), sk]),
        [pk, sk],
      );
    });

    it("should throw for a JWK whose keys are not a key pair", async () => {
      const other = randomBytes(ML_DSA_44.pubSize);
      const otherSk = randomBytes(ML_DSA_44.privSize);
      for (
        const derived of [
          [other, sk.slice()],
          [pk.slice(), otherSk],
          [pk.slice(0, 100), sk.slice()],
          [pk.slice(), sk.slice(1)],
          [pk.slice(), sk.slice(), "extra"].slice(1),
          [Array.from(pk), sk.slice()],
          [pk.buffer.slice(0), sk.slice()],
          [pk.slice()],
          [],
          pk,
          undefined,
          null,
          "pk",
        ]
      ) {
        await assertRejects(
          () =>
            importKeyPairJwk(
              ML_DSA_44,
              jwk,
              () => derived as [Uint8Array, Uint8Array],
            ),
          JoseError,
          '"pub" must be the public key of "priv"',
        );
      }
    });

    it("should take the keys of another realm", async () => {
      const derived = vm.runInNewContext(
        `[new Uint8Array([${pk.join(",")}]), new Uint8Array([${
          sk.join(",")
        }])]`,
      );
      assertEquals(
        await importKeyPairJwk(ML_DSA_44, jwk, () => derived),
        [pk, sk],
      );
    });

    it("should throw what the function throws", async () => {
      const error = new Error("derive");
      const rejected = await assertRejects(() =>
        importKeyPairJwk(ML_DSA_44, jwk, () => {
          throw error;
        })
      );
      assertEquals(rejected, error);
      await assertRejects(
        () => importKeyPairJwk(ML_DSA_44, jwk, () => Promise.reject(error)),
        Error,
        "derive",
      );
    });

    it("should erase the private keys whatever is thrown after deriving", async () => {
      const error = new Error("getter");
      // An array whose element throws when it is read.
      let given: Uint8Array | undefined;
      const rejected = await assertRejects(() =>
        importKeyPairJwk(ML_DSA_44, jwk, (privateKey) => {
          given = privateKey;
          const derived = [pk.slice()];
          Object.defineProperty(derived, 1, {
            get: () => {
              throw error;
            },
          });
          return derived as [Uint8Array, Uint8Array];
        })
      );
      assertEquals(rejected, error);
      assertEquals(given, new Uint8Array(sk.length));
      // One whose public key throws when it is read: the private key which
      // is derived is erased all the same.
      const derivedSk = sk.slice();
      given = undefined;
      assertEquals(
        await assertRejects(() =>
          importKeyPairJwk(ML_DSA_44, jwk, (privateKey) => {
            given = privateKey;
            const derived: Uint8Array[] = [];
            Object.defineProperty(derived, 0, {
              get: () => {
                throw error;
              },
            });
            Object.defineProperty(derived, 1, { value: derivedSk });
            return derived as [Uint8Array, Uint8Array];
          })
        ),
        error,
      );
      assertEquals(given, new Uint8Array(sk.length));
      assertEquals(derivedSk, new Uint8Array(sk.length));
      // An array whose iterator throws, which is not used.
      const derived = [pk.slice(), sk.slice()];
      Object.defineProperty(derived, Symbol.iterator, {
        value: () => {
          throw error;
        },
      });
      assertEquals(
        await importKeyPairJwk(
          ML_DSA_44,
          jwk,
          () => derived as [Uint8Array, Uint8Array],
        ),
        [pk, sk],
      );
      assertEquals(derived[1], new Uint8Array(sk.length));
      // And the private key which is derived, of another realm too.
      const foreign = vm.runInNewContext(
        `[new Uint8Array([${pk.join(",")}]), new Uint8Array([${
          sk.join(",")
        }])]`,
      );
      Object.defineProperty(foreign[1], "fill", {
        value: () => {
          throw error;
        },
      });
      await importKeyPairJwk(ML_DSA_44, jwk, () => foreign);
      assertEquals(Array.from(foreign[1]), Array.from(new Uint8Array(32)));
    });

    it("should throw for what is not a function", async () => {
      for (const fn of [undefined, null, "derive", {}]) {
        await assertRejects(
          () =>
            importKeyPairJwk(
              ML_DSA_44,
              jwk,
              fn as unknown as () => [Uint8Array, Uint8Array],
            ),
          JoseError,
          "deriveKeyPair must be a function",
        );
      }
    });

    it("should check the JWK as importPrivateJwk does, before deriving", async () => {
      let called = false;
      const derive = (): [Uint8Array, Uint8Array] => {
        called = true;
        return [pk, sk];
      };
      for (
        const [bad, message] of [
          [exportPublicJwk(ML_DSA_44, pk), '"priv" must be 32 octets'],
          [{ ...jwk, alg: "ML-DSA-65" }, '"alg" must be "ML-DSA-44"'],
          [{ ...jwk, kty: "OKP" }, '"kty" must be "AKP"'],
          [{ ...jwk, pub: "" }, '"pub" must be 1312 octets'],
        ] as const
      ) {
        await assertRejects(
          () => importKeyPairJwk(ML_DSA_44, bad, derive),
          JoseError,
          message,
        );
      }
      await assertRejects(
        () =>
          importKeyPairJwk(
            { alg: "", pubSize: 1, privSize: 1 },
            jwk,
            derive,
          ),
        JoseError,
        '"alg" of the algorithm must be a non-empty string',
      );
      assertEquals(called, false);
    });
  });

  describe("SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-128f", () => {
    it("should not take the keys of each other, which have the same sizes", () => {
      const pk = randomBytes(32);
      const sk = randomBytes(64);
      const jwk = exportPrivateJwk(SLH_DSA_SHAKE_128S, pk, sk);
      assertEquals(importPrivateJwk(SLH_DSA_SHAKE_128S, jwk), sk);
      assertThrows(
        () => importPrivateJwk(SLH_DSA_SHAKE_128F, jwk),
        JoseError,
        '"alg" must be "SLH-DSA-SHAKE-128f"',
      );
    });
  });

  describe("an algorithm which the package does not have", () => {
    const SLH_DSA_SHA2_128S: AkpAlgorithm<"SLH-DSA-SHA2-128s"> = {
      alg: "SLH-DSA-SHA2-128s",
      pubSize: 32,
      privSize: 64,
    };

    it("should work as the ones of the package", async () => {
      const pk = randomBytes(32);
      const sk = randomBytes(64);
      const jwk = exportPrivateJwk(SLH_DSA_SHA2_128S, pk, sk);
      assertEquals(jwk, {
        kty: "AKP",
        alg: "SLH-DSA-SHA2-128s",
        pub: referenceEncode(pk),
        priv: referenceEncode(sk),
      });
      assertEquals(importPrivateJwk(SLH_DSA_SHA2_128S, jwk), sk);
      assertEquals(
        importPublicJwk(
          SLH_DSA_SHA2_128S,
          exportPublicJwk(SLH_DSA_SHA2_128S, pk),
        ),
        pk,
      );
      assertEquals(
        await calculateJwkThumbprint(SLH_DSA_SHA2_128S, pk),
        await referenceThumbprint("SLH-DSA-SHA2-128s", pk),
      );
    });

    it("should work with keys of no octets", () => {
      const EMPTY: AkpAlgorithm = { alg: "EMPTY", pubSize: 0, privSize: 0 };
      const empty = new Uint8Array(0);
      const jwk = exportPrivateJwk(EMPTY, empty, empty);
      assertEquals(jwk, { kty: "AKP", alg: "EMPTY", pub: "", priv: "" });
      assertEquals(importPrivateJwk(EMPTY, jwk), empty);
    });

    it("should work with another name of the algorithm of the same keys", () => {
      const pk = randomBytes(ML_DSA_65.pubSize);
      const renamed = { ...ML_DSA_65, alg: "X-ML-DSA-65" };
      const jwk = exportPublicJwk(renamed, pk);
      assertEquals(jwk.alg, "X-ML-DSA-65");
      assertEquals(importPublicJwk(renamed, jwk), pk);
      assertThrows(() => importPublicJwk(ML_DSA_65, jwk), JoseError);
    });
  });

  describe("an algorithm which is not valid", () => {
    const pk = randomBytes(32);
    const sk = randomBytes(64);
    const jwk = exportPrivateJwk(SLH_DSA_SHAKE_128S, pk, sk);
    /** Calls each function of the package which takes an algorithm. */
    const uses = (alg: unknown): (() => unknown)[] => {
      const a = alg as AkpAlgorithm;
      return [
        () => exportPublicJwk(a, pk),
        () => exportPrivateJwk(a, pk, sk),
        () => importPublicJwk(a, { ...jwk, priv: undefined }),
        () => importPrivateJwk(a, jwk),
      ];
    };

    it("should throw for what is not an algorithm", async () => {
      for (const alg of [undefined, null, 0, "SLH-DSA-SHAKE-128s", true]) {
        for (const use of uses(alg)) {
          assertThrows(use, JoseError, "alg must be an algorithm");
        }
        await assertRejects(
          () => calculateJwkThumbprint(alg as unknown as AkpAlgorithm, pk),
          JoseError,
          "alg must be an algorithm",
        );
      }
    });

    it("should throw for an empty name", async () => {
      // A JWK with "alg": "" would be taken for one of it.
      const alg = { ...SLH_DSA_SHAKE_128S, alg: "" };
      for (const use of uses(alg)) {
        assertThrows(
          use,
          JoseError,
          '"alg" of the algorithm must be a non-empty string',
        );
      }
      await assertRejects(
        () => calculateJwkThumbprint(alg, pk),
        JoseError,
        '"alg" of the algorithm must be a non-empty string',
      );
    });

    it("should throw for a size which is not a non-negative integer", async () => {
      for (
        const size of [
          // 1.5 octets would be decoded from 2 characters as 1.
          1.5,
          -1,
          NaN,
          Infinity,
          2 ** 53,
          "32",
          32n,
          undefined,
          null,
          new Number(32),
        ]
      ) {
        for (const name of ["pubSize", "privSize"]) {
          const alg = { ...SLH_DSA_SHAKE_128S, [name]: size };
          for (const use of uses(alg)) {
            assertThrows(
              use,
              JoseError,
              `${name} of the algorithm must be a non-negative integer`,
            );
          }
          await assertRejects(
            () => calculateJwkThumbprint(alg as AkpAlgorithm, pk),
            JoseError,
            `${name} of the algorithm must be a non-negative integer`,
          );
        }
      }
    });

    it("should read each property of the algorithm once", () => {
      // One which changes is used as it was when it was checked.
      const reads = { alg: 0, pubSize: 0, privSize: 0 };
      const alg = {
        get alg(): string {
          return reads.alg++ === 0 ? "SLH-DSA-SHAKE-128s" : "";
        },
        get pubSize(): number {
          return reads.pubSize++ === 0 ? 32 : 1.5;
        },
        get privSize(): number {
          return reads.privSize++ === 0 ? 64 : -1;
        },
      };
      assertEquals(importPrivateJwk(alg, jwk), sk);
      assertEquals(reads, { alg: 1, pubSize: 1, privSize: 1 });
    });
  });

  describe("calculateJwkThumbprint", () => {
    const pk = randomBytes(ML_DSA_65.pubSize);

    it("should give the same for the same public key", async () => {
      assertEquals(
        await calculateJwkThumbprint(ML_DSA_65, pk),
        await calculateJwkThumbprint(ML_DSA_65, pk.slice()),
      );
    });

    it("should give another for another public key", async () => {
      const other = pk.slice();
      other[other.length - 1] ^= 1;
      assertEquals(
        await calculateJwkThumbprint(ML_DSA_65, pk) ===
          await calculateJwkThumbprint(ML_DSA_65, other),
        false,
      );
    });

    it("should give another for another algorithm", async () => {
      const key = randomBytes(32);
      assertEquals(
        await calculateJwkThumbprint(SLH_DSA_SHAKE_128S, key) ===
          await calculateJwkThumbprint(SLH_DSA_SHAKE_128F, key),
        false,
      );
    });

    it("should use the hash function of the option", async () => {
      for (
        const [hash, length] of [
          [undefined, 43],
          ["SHA-256", 43],
          ["SHA-384", 64],
          ["SHA-512", 86],
        ] as const
      ) {
        const thumbprint = await calculateJwkThumbprint(ML_DSA_65, pk, {
          hash,
        });
        assertEquals(thumbprint.length, length);
        assertEquals(
          thumbprint,
          await referenceThumbprint("ML-DSA-65", pk, hash),
        );
      }
      assertEquals(
        await calculateJwkThumbprint(ML_DSA_65, pk, {}),
        await calculateJwkThumbprint(ML_DSA_65, pk),
      );
    });

    it("should ignore a hash which the options inherit", async () => {
      const expected = await calculateJwkThumbprint(ML_DSA_65, pk);
      const proto = Object.prototype as unknown as Record<string, unknown>;
      // Another hash function, and one which would be rejected if it were
      // taken for the option.
      for (const hash of ["SHA-512", "SHA-1"]) {
        // from Object.prototype, which something else has polluted
        proto.hash = hash;
        try {
          assertEquals(
            await calculateJwkThumbprint(ML_DSA_65, pk, {}),
            expected,
          );
          // and not in place of the one which the options have themselves
          assertEquals(
            await calculateJwkThumbprint(ML_DSA_65, pk, { hash: "SHA-384" }),
            await referenceThumbprint("ML-DSA-65", pk, "SHA-384"),
          );
        } finally {
          delete proto.hash;
        }
        // from a prototype of the options
        assertEquals(
          await calculateJwkThumbprint(ML_DSA_65, pk, Object.create({ hash })),
          expected,
        );
      }
      // Options without a prototype have their own.
      assertEquals(
        await calculateJwkThumbprint(
          ML_DSA_65,
          pk,
          Object.assign(Object.create(null), { hash: "SHA-384" }),
        ),
        await referenceThumbprint("ML-DSA-65", pk, "SHA-384"),
      );
    });

    it("should reject for another hash function", async () => {
      // What a caller without the types can give: the Web Cryptography API
      // would take most of them.
      for (
        const hash of [
          "SHA-1",
          "SHA-224",
          "SHA3-256",
          "sha-256",
          "SHA256",
          "SHA-256 ",
          "",
          256,
          { name: "SHA-256" },
          ["SHA-256"],
          new String("SHA-256"),
        ]
      ) {
        await assertRejects(
          // deno-lint-ignore no-explicit-any
          () => calculateJwkThumbprint(ML_DSA_65, pk, { hash: hash as any }),
          JoseError,
          'hash must be "SHA-256", "SHA-384" or "SHA-512"',
        );
      }
    });

    it("should reject for the name of an algorithm which JSON escapes", async () => {
      // RFC 7638, Section 3.3: the values are hashed without being escaped,
      // so the thumbprint of such a JWK is not defined.
      const key = new Uint8Array([0xff]);
      for (
        const name of [
          'a"b',
          "a\\b",
          "a\nb",
          "a\tb",
          "\u0000",
          "a\u001fb",
          // A surrogate which is not one of a pair, which has no UTF-8.
          "a\ud800",
          "\udc00b",
          // Not a string, which is not an algorithm at all.
          undefined,
          null,
          1,
          {},
          ["ML-DSA-65"],
          // A String object, which JSON takes for a string.
          new String("BOXED"),
          // What cannot be in JSON, or in a string.
          1n,
          Symbol("ALG"),
        ]
      ) {
        await assertRejects(
          () =>
            calculateJwkThumbprint(
              // deno-lint-ignore no-explicit-any
              { alg: name as any, pubSize: 1, privSize: 1 },
              key,
            ),
          JoseError,
          typeof name === "string"
            ? '"alg" must be a string which JSON does not escape'
            : '"alg" of the algorithm must be a non-empty string',
        );
      }
    });

    it("should hash the name of an algorithm which JSON does not escape as it is", async () => {
      const key = new Uint8Array([0xff]);
      for (
        const name of [
          "a b",
          "a/b",
          "a'b",
          "\u007f",
          "\u2028",
          "アルゴリズム",
          // A pair of surrogates.
          "\ud83d\udd11",
        ]
      ) {
        const digest = await crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(`{"alg":"${name}","kty":"AKP","pub":"_w"}`),
        );
        assertEquals(
          await calculateJwkThumbprint(
            { alg: name, pubSize: 1, privSize: 1 },
            key,
          ),
          referenceEncode(new Uint8Array(digest)),
          JSON.stringify(name),
        );
      }
    });
  });

  describe("JoseError", () => {
    it("should be an Error with its name", () => {
      const e = new JoseError("failed");
      assertEquals(e instanceof Error, true);
      assertEquals(e.name, "JoseError");
      assertEquals(e.message, "failed");
      assertEquals(String(e), "JoseError: failed");
    });

    it("should not have the value which was rejected in its message", () => {
      const sk = randomBytes(32);
      const jwk = exportPrivateJwk(ML_DSA_44, randomBytes(1312), sk);
      let message = "";
      try {
        importPublicJwk(ML_DSA_44, jwk);
      } catch (e: unknown) {
        message = (e as Error).message;
      }
      assertEquals(message.includes(jwk.priv), false);
      try {
        importPrivateJwk(ML_DSA_44, { ...jwk, priv: jwk.priv + "A" });
      } catch (e: unknown) {
        message = (e as Error).message;
      }
      assertEquals(message.includes(jwk.priv), false);
    });
  });

  describe("the types", () => {
    it("should keep the name of the algorithm", () => {
      const pk = randomBytes(ML_DSA_65.pubSize);
      const publicJwk: AkpPublicJwk<"ML-DSA-65"> = exportPublicJwk(
        ML_DSA_65,
        pk,
      );
      const privateJwk: AkpPrivateJwk<"ML-DSA-65"> = exportPrivateJwk(
        ML_DSA_65,
        pk,
        randomBytes(32),
      );
      // @ts-expect-error It is not a JWK of ML-DSA-44.
      const other: AkpPublicJwk<"ML-DSA-44"> = publicJwk;
      assertEquals(other.alg as string, "ML-DSA-65");
      assertEquals(privateJwk.alg, "ML-DSA-65");
    });

    it("should not take a key pair for a public key", () => {
      const pk = randomBytes(ML_DSA_65.pubSize);
      const privateJwk = exportPrivateJwk(ML_DSA_65, pk, randomBytes(32));
      // @ts-expect-error A JWK with "priv" is not a public key.
      const publicJwk: AkpPublicJwk = privateJwk;
      assertThrows(
        () => importPublicJwk(ML_DSA_65, publicJwk),
        JoseError,
      );
    });

    it("should take the parameters which do not depend on the key type", () => {
      const pk = randomBytes(ML_DSA_65.pubSize);
      const jwk: AkpPublicJwk = {
        ...exportPublicJwk(ML_DSA_65, pk),
        kid: "key-1",
        use: "sig",
        key_ops: ["verify"],
        ext: true,
      };
      assertEquals(importPublicJwk(ML_DSA_65, jwk), pk);
    });
  });
});
