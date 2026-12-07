import { assertEquals, assertRejects, assertThrows } from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import * as vm from "node:vm";

import { PasetoError } from "../mod.ts";
import {
  hexToBytes,
  type KeyType,
  paserk,
  randomBytes,
  sequence,
  textOf,
  toyMlDsa,
  utf8,
  type VersionCase,
  VERSIONS,
} from "./utils.ts";
import { type KeyVector, loadKeyVectors } from "./vectors.ts";

// The keys, which are PASERK of the types "local", "secret" and "public":
// the test vectors of PASERK, what makes a key out of octets, and that a key
// is one of one version and of one purpose.

const TYPES: KeyType[] = ["local", "secret", "public"];

const VECTORS = new Map<string, KeyVector[]>();
for (const { version } of VERSIONS) {
  for (const type of TYPES) {
    VECTORS.set(`${version}.${type}`, await loadKeyVectors(version, type));
  }
}

/** The size of a key of a type of a version, in octets. */
function sizeOf(v: VersionCase, type: KeyType): number {
  return type === "public" ? v.pkSize : 32;
}

/** What makes a key of a type of a version out of octets. */
function encoderOf(
  v: VersionCase,
  type: KeyType,
): (octets: Uint8Array) => string {
  return type === "local"
    ? v.encodeLocalKey
    : type === "secret"
    ? v.encodeSecretKey
    : v.encodePublicKey;
}

/** The name of the octets of a type in the messages. */
const NAMES: Record<KeyType, string> = {
  local: "key",
  secret: "seed",
  public: "pk",
};

/**
 * Gives a key to what takes the keys of a type of a version, and gives back
 * the octets which were read of it.
 */
async function read(
  v: VersionCase,
  type: KeyType,
  key: string,
): Promise<Uint8Array> {
  const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
  if (type === "secret") {
    let seed: Uint8Array | undefined;
    await v.createSigner(key, (sk) => {
      seed = sk.slice();
      return toy.deriveKeyPair(sk);
    }, toy.createSigner);
    return seed!;
  }
  if (type === "public") {
    let pk: Uint8Array | undefined;
    await v.createVerifier(key, (octets) => {
      pk = octets.slice();
      return toy.createVerifier(octets);
    });
    return pk!;
  }
  // What a symmetric key is cannot be looked at: it is the one which
  // decrypts what the key of the same octets encrypts.
  await v.createEncryptor(key);
  await v.createDecryptor(key);
  return new Uint8Array(0);
}

VERSIONS.forEach((v) =>
  describe(`the keys of ${v.version}`, () => {
    const n = v.version.slice(1);
    const other = VERSIONS.find((o) => o !== v)!;

    for (const type of TYPES) {
      const vectors = VECTORS.get(`${v.version}.${type}`)!;
      const accepted = vectors.filter((t) => !t["expect-fail"]);
      const rejected = vectors.filter((t) => t["expect-fail"]);
      const size = sizeOf(v, type);
      const encode = encoderOf(v, type);
      const notKey =
        `key must be a PASERK which is "k${n}.${type}." and ${size} octets in base64url`;

      describe(`k${n}.${type}`, () => {
        describe("test vectors", () => {
          it("should have the tests of the type", () => {
            assertEquals(accepted.length, 4);
            assertEquals(rejected.length, 11);
          });

          accepted.forEach((t) =>
            describe(t.name, () => {
              const octets = hexToBytes(t.key!);

              it("should have a key of the size of the type", () => {
                assertEquals(octets.length, size);
                assertEquals(t.paserk, paserk(v.version, type, octets));
                if (type === "secret") {
                  // The key is the seed, and not what is expanded from it.
                  assertEquals(t.seed, t.key);
                  assertEquals(t["public-key"]!.length, 2 * v.pkSize);
                }
              });

              it("should make the key out of the octets", () => {
                assertEquals(encode(octets), t.paserk);
              });

              it("should take the key for its octets", async () => {
                const res = await read(v, type, t.paserk);
                if (type !== "local") {
                  assertEquals(res, octets);
                }
              });
            })
          );

          rejected.forEach((t) =>
            it(`should reject ${t.name}: ${t.comment}`, async () => {
              assertEquals(t.key, null);
              await assertRejects(
                () => read(v, type, t.paserk),
                PasetoError,
                notKey,
              );
            })
          );
        });

        describe("a key", () => {
          it("should be the header of the type and the octets in base64url", () => {
            const octets = randomBytes(size);
            const key = encode(octets);
            assertEquals(key, paserk(v.version, type, octets));
            assertEquals(key.startsWith(`k${n}.${type}.`), true);
            assertEquals(
              key.length,
              `k${n}.${type}.`.length + Math.ceil(size * 4 / 3),
            );
          });

          it("should be made of octets which are not changed", () => {
            const octets = sequence(size, 1);
            const key = encode(octets);
            assertEquals(octets, sequence(size, 1));
            // The key does not depend on what the octets are afterwards.
            octets.fill(0);
            assertEquals(key, paserk(v.version, type, sequence(size, 1)));
          });

          it("should be made of the octets of a view of a larger buffer", () => {
            const buffer = randomBytes(size + 16);
            const octets = buffer.subarray(8, 8 + size);
            assertEquals(encode(octets), paserk(v.version, type, octets));
          });

          it("should be made of the octets of another realm", () => {
            const octets = randomBytes(size);
            const foreign: Uint8Array = vm.runInNewContext(
              `new Uint8Array([${octets.join(",")}])`,
            );
            assertEquals(encode(foreign), paserk(v.version, type, octets));
          });

          for (
            const length of [
              ...new Set([0, 31, 33, size - 1, size + 1, other.pkSize, 4896]),
            ].filter((length) => length !== size)
          ) {
            it(`should not be made of ${length} octets`, () => {
              assertThrows(
                () => encode(new Uint8Array(length)),
                PasetoError,
                `${NAMES[type]} must be a Uint8Array of ${size} octets`,
              );
            });
          }

          it("should not be made of what is not a Uint8Array", () => {
            const values: unknown[] = [
              undefined,
              null,
              "k".repeat(size),
              paserk(v.version, type, new Uint8Array(size)),
              new ArrayBuffer(size),
              new Uint16Array(size),
              new Uint8ClampedArray(size),
              new DataView(new ArrayBuffer(size)),
              Array.from({ length: size }, () => 0),
              { length: size },
            ];
            for (const value of values) {
              assertThrows(
                () => encode(value as Uint8Array),
                PasetoError,
                `${NAMES[type]} must be a Uint8Array of ${size} octets`,
              );
            }
          });
        });
      });
    }

    describe("a key of one version and of one purpose", () => {
      const message = (type: KeyType) =>
        `key must be a PASERK which is "k${n}.${type}." and ${
          sizeOf(v, type)
        } octets in base64url`;

      it("should not be a symmetric key of the other version", async () => {
        const octets = randomBytes(32);
        // The octets are a key of both, and each has its own.
        const token = await (await v.createEncryptor(v.encodeLocalKey(octets)))
          .encrypt(utf8("hello"));
        assertEquals(
          textOf(
            (await (await v.createDecryptor(v.encodeLocalKey(octets))).decrypt(
              token,
            )).payload,
          ),
          "hello",
        );
        const key = other.encodeLocalKey(octets);
        await assertRejects(
          () => v.createEncryptor(key),
          PasetoError,
          message("local"),
        );
        await assertRejects(
          () => v.createDecryptor(key),
          PasetoError,
          message("local"),
        );
      });

      it("should not be a private key of the other version", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const seed = randomBytes(32);
        await v.createSigner(
          v.encodeSecretKey(seed),
          toy.deriveKeyPair,
          toy.createSigner,
        );
        const calls = toy.calls.derived.length;
        await assertRejects(
          () =>
            v.createSigner(
              other.encodeSecretKey(seed),
              toy.deriveKeyPair,
              toy.createSigner,
            ),
          PasetoError,
          message("secret"),
        );
        // Before anything is called with the seed.
        assertEquals(toy.calls.derived.length, calls);
      });

      it("should not be a public key of the other version", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        await assertRejects(
          () =>
            v.createVerifier(
              other.encodePublicKey(randomBytes(other.pkSize)),
              toy.createVerifier,
            ),
          PasetoError,
          message("public"),
        );
      });

      it("should not be a symmetric key where it is the seed of a signer, nor the seed where it is a symmetric key", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const octets = randomBytes(32);
        await assertRejects(
          () => v.createEncryptor(v.encodeSecretKey(octets)),
          PasetoError,
          message("local"),
        );
        await assertRejects(
          () => v.createDecryptor(v.encodeSecretKey(octets)),
          PasetoError,
          message("local"),
        );
        await assertRejects(
          () =>
            v.createSigner(
              v.encodeLocalKey(octets),
              toy.deriveKeyPair,
              toy.createSigner,
            ),
          PasetoError,
          message("secret"),
        );
        assertEquals(toy.calls.derived.length, 0);
      });

      it("should not be a public key where it is a private one, nor a private key where it is a public one", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const seed = randomBytes(32);
        await assertRejects(
          () => v.createVerifier(v.encodeSecretKey(seed), toy.createVerifier),
          PasetoError,
          message("public"),
        );
        await assertRejects(
          () =>
            v.createSigner(
              v.encodePublicKey(toy.publicKeyOf(seed)),
              toy.deriveKeyPair,
              toy.createSigner,
            ),
          PasetoError,
          message("secret"),
        );
        assertEquals(toy.calls.derived.length, 0);
      });
    });
  })
);
