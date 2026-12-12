import { assertEquals, assertInstanceOf, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import * as vm from "node:vm";

import {
  type CreateMlDsaSigner,
  type CreateMlDsaVerifier,
  type DeriveMlDsaKeyPair,
  PasetoError,
} from "../mod.ts";
import {
  notKeys,
  publicKey,
  randomBytes,
  referenceDecode,
  referenceEncode,
  referencePae,
  secretKey,
  sequence,
  textOf,
  toyMlDsa,
  utf8,
  VERSIONS,
} from "./utils.ts";

// The tokens of the purpose "public": what the signers and the verifiers
// accept and reject, with a toy in place of ML-DSA, which the package is
// given and does not have. The test vectors are verified with ML-DSA in
// ./interop/mldsa.test.ts, and in ./webcrypto.test.ts by the runtime.

/** What is not a Uint8Array, for an option which has to be one. */
const NOT_BYTES: unknown[] = [null, "footer", new ArrayBuffer(4), [1, 2]];

VERSIONS.forEach((v) =>
  describe(`${v.version}.public`, () => {
    const header = `${v.version}.public.`;
    const other = VERSIONS.find((o) => o !== v)!;

    /** A signer and a verifier of a key pair of the toy. */
    async function setup() {
      const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
      const seed = randomBytes(32);
      const pk = toy.publicKeyOf(seed);
      const signer = await v.createSigner(
        secretKey(v, seed),
        toy.deriveKeyPair,
        toy.createSigner,
      );
      const verifier = await v.createVerifier(
        publicKey(v, pk),
        toy.createVerifier,
      );
      return { toy, seed, pk, signer, verifier };
    }

    describe("sign and verify", () => {
      for (const size of [0, 1, 100, 70000]) {
        it(`should round-trip a payload of ${size} octets`, async () => {
          const { signer, verifier } = await setup();
          const payload = randomBytes(size);
          const token = await signer.sign(payload);

          // The header, and the payload and the signature.
          assertEquals(token.startsWith(header), true);
          assertEquals(token.split(".").length, 3);
          const body = referenceDecode(token.slice(header.length));
          assertEquals(body.length, size + v.sigSize);
          // The payload is in the token as it is.
          assertEquals(body.subarray(0, size), payload);
          const res = await verifier.verify(token);
          assertEquals(res.payload, payload);
          assertEquals(res.footer, new Uint8Array(0));
        });
      }

      it("should round-trip a footer and an implicit assertion", async () => {
        const { signer, verifier } = await setup();
        const payload = utf8("PASETO ☃\u0000message");
        const footer = utf8('{"kid":"鍵"}');
        const implicitAssertion = randomBytes(40);
        const token = await signer.sign(payload, { footer, implicitAssertion });

        const parts = token.split(".");
        assertEquals(parts.length, 4);
        assertEquals(parts[3], referenceEncode(footer));
        const res = await verifier.verify(token, { implicitAssertion });
        assertEquals(res.payload, payload);
        assertEquals(res.footer, footer);
        assertEquals(
          (await verifier.verify(token, { implicitAssertion, footer })).payload,
          payload,
        );
      });

      it("should sign and verify the public key, the header, the payload, the footer and the assertion", async () => {
        const { toy, pk, signer, verifier } = await setup();
        const payload = utf8("hello");
        const footer = utf8("footer");
        const implicitAssertion = utf8("assertion");
        const token = await signer.sign(payload, { footer, implicitAssertion });
        await verifier.verify(token, { implicitAssertion });

        // PAE of the specification, of the five in their order: what ML-DSA
        // is given is this alone, so that the context string is empty.
        const expected = referencePae([
          pk,
          utf8(header),
          payload,
          footer,
          implicitAssertion,
        ]);
        assertEquals(toy.calls.signed, [expected]);
        assertEquals(toy.calls.verified, [expected]);

        // None of them is left out when it is empty.
        await verifier.verify(await signer.sign(new Uint8Array(0)));
        const empty = referencePae([
          pk,
          utf8(header),
          new Uint8Array(0),
          new Uint8Array(0),
          new Uint8Array(0),
        ]);
        assertEquals(toy.calls.signed[1], empty);
        assertEquals(toy.calls.verified[1], empty);
      });

      it("should give a token with no footer for an empty one", async () => {
        const { signer, verifier } = await setup();
        const token = await signer.sign(utf8("hello"), {
          footer: new Uint8Array(0),
        });
        assertEquals(token.split(".").length, 3);
        const res = await verifier.verify(token, { footer: new Uint8Array(0) });
        assertEquals(res.footer, new Uint8Array(0));
      });

      it("should take the octets of another realm", async () => {
        const foreign = (bytes: Uint8Array): Uint8Array =>
          vm.runInNewContext(`new Uint8Array([${bytes.join(",")}])`);
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const seed = randomBytes(32);
        const signer = await v.createSigner(
          secretKey(v, seed),
          toy.deriveKeyPair,
          toy.createSigner,
        );
        const verifier = await v.createVerifier(
          publicKey(v, toy.publicKeyOf(seed)),
          toy.createVerifier,
        );
        const token = await signer.sign(foreign(utf8("hello")), {
          footer: foreign(utf8("footer")),
        });
        const res = await verifier.verify(token, {
          footer: foreign(utf8("footer")),
        });
        assertEquals(textOf(res.payload), "hello");
        assertInstanceOf(res.payload, Uint8Array);
      });
    });

    describe("a signer", () => {
      it("should tell the version and the purpose", async () => {
        const { signer } = await setup();
        assertEquals(signer.version, v.version);
        assertEquals(signer.purpose, "public");
      });

      it("should give access to nothing but what it is", async () => {
        const { signer } = await setup();
        assertEquals(Reflect.ownKeys(signer).sort(), [
          "destroy",
          "purpose",
          "sign",
          "version",
        ]);
        assertEquals(Object.isFrozen(signer), true);
      });

      it("should derive the public key and create the signer of ML-DSA from the seed of the key, which it erases", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const seed = randomBytes(32);
        let derived: Uint8Array | undefined;
        let signerKey: Uint8Array | undefined;
        await v.createSigner(
          secretKey(v, seed),
          (sk) => {
            derived = sk.slice();
            return toy.deriveKeyPair(sk);
          },
          (sk) => {
            signerKey = sk.slice();
            return toy.createSigner(sk);
          },
        );
        // The seed which the key has.
        assertEquals(derived, seed);
        assertEquals(signerKey, seed);
        assertEquals(toy.calls.derived.length, 1);
        assertEquals(toy.calls.signerKeys.length, 1);
        // What is read of the key is erased once the signer is created.
        assertEquals(toy.calls.derived[0], new Uint8Array(32));
        assertEquals(toy.calls.signerKeys[0], new Uint8Array(32));
      });

      it("should erase the private key which the function gives with the public key", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        let sk: Uint8Array | undefined;
        const deriveKeyPair: DeriveMlDsaKeyPair = async (seed) => {
          const pair = await toy.deriveKeyPair(seed);
          sk = pair[1];
          return pair;
        };
        await v.createSigner(
          secretKey(v, randomBytes(32)),
          deriveKeyPair,
          toy.createSigner,
        );
        assertEquals(sk, new Uint8Array(32));
      });

      it("should create the signer of ML-DSA from the seed, even if the function gives it back as the private key", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const seed = randomBytes(32);
        let given: Uint8Array | undefined;
        let signerKey: Uint8Array | undefined;
        // The private key is the seed: the array which the function is given.
        const deriveKeyPair: DeriveMlDsaKeyPair = (sk) => {
          given = sk;
          return Promise.resolve([toy.publicKeyOf(sk), sk]);
        };
        const signer = await v.createSigner(
          secretKey(v, seed),
          deriveKeyPair,
          (sk) => {
            signerKey = sk.slice();
            return toy.createSigner(sk);
          },
        );
        // Not the zeros which the private key is erased to.
        assertEquals(signerKey, seed);
        assertEquals(given, new Uint8Array(32));
        const verifier = await v.createVerifier(
          publicKey(v, toy.publicKeyOf(seed)),
          toy.createVerifier,
        );
        const { payload } = await verifier.verify(
          await signer.sign(utf8("hello")),
        );
        assertEquals(textOf(payload), "hello");
      });

      it("should reject after destroy(), and destroy the signer of ML-DSA", async () => {
        const { toy, signer } = await setup();
        assertEquals(toy.calls.destroyed, 0);
        signer.destroy();
        assertEquals(toy.calls.destroyed, 1);
        await assertRejects(
          () => signer.sign(utf8("hello")),
          PasetoError,
          "the signer is destroyed",
        );
        // Not an error the second time, and not destroyed again.
        signer.destroy();
        assertEquals(toy.calls.destroyed, 1);
      });

      it("should take a signer of ML-DSA which cannot be destroyed", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const createSigner: CreateMlDsaSigner = async (sk) => {
          const { alg, sign } = await toy.createSigner(sk);
          return { alg, sign };
        };
        const seed = randomBytes(32);
        const signer = await v.createSigner(
          secretKey(v, seed),
          toy.deriveKeyPair,
          createSigner,
        );
        const verifier = await v.createVerifier(
          publicKey(v, toy.publicKeyOf(seed)),
          toy.createVerifier,
        );
        await verifier.verify(await signer.sign(utf8("hello")));
        signer.destroy();
        await assertRejects(() => signer.sign(utf8("hello")), PasetoError);
      });

      // A key is a PASERK of the type "secret" of the version: the seed
      // together with what it is for (Algorithm Lucidity of the
      // specification).
      const notSecretKey = `key must be a PASERK which is "k${
        v.version.slice(1)
      }.secret." and 32 octets in base64url`;

      it("should take the key which the package makes of the seed", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const seed = randomBytes(32);
        const key = v.encodeSecretKey(seed);
        assertEquals(key, secretKey(v, seed));
        const signer = await v.createSigner(
          key,
          toy.deriveKeyPair,
          toy.createSigner,
        );
        const verifier = await v.createVerifier(
          v.encodePublicKey(toy.publicKeyOf(seed)),
          toy.createVerifier,
        );
        const res = await verifier.verify(await signer.sign(utf8("hello")));
        assertEquals(textOf(res.payload), "hello");
      });

      for (const size of [0, 31, 33, 64, 2560, 4896]) {
        it(`should reject a seed of ${size} octets`, async () => {
          const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
          await assertRejects(
            () =>
              v.createSigner(
                secretKey(v, new Uint8Array(size)),
                toy.deriveKeyPair,
                toy.createSigner,
              ),
            PasetoError,
            notSecretKey,
          );
          // Before anything is called with it.
          assertEquals(toy.calls.derived.length, 0);
          assertEquals(toy.calls.signerKeys.length, 0);
        });
      }

      for (
        const [what, key] of notKeys(v.version, "secret", sequence(32, 0xe0))
      ) {
        it(`should reject, for a key, ${what}`, async () => {
          const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
          await assertRejects(
            () =>
              v.createSigner(
                key as string,
                toy.deriveKeyPair,
                toy.createSigner,
              ),
            PasetoError,
            notSecretKey,
          );
          assertEquals(toy.calls.derived.length, 0);
          assertEquals(toy.calls.signerKeys.length, 0);
        });
      }

      it("should reject the functions of another parameter set", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const wrong = toyMlDsa(other.alg, other.pkSize, other.sigSize);
        const seed = randomBytes(32);
        // The public key of the other parameter set is of another size.
        await assertRejects(
          () =>
            v.createSigner(
              secretKey(v, seed),
              wrong.deriveKeyPair,
              toy.createSigner,
            ),
          PasetoError,
          `deriveKeyPair must give a public key of ${v.alg} (${v.pkSize} octets)`,
        );
        // Before a signer is created.
        assertEquals(toy.calls.signerKeys.length, 0);
        await assertRejects(
          () =>
            v.createSigner(
              secretKey(v, seed),
              toy.deriveKeyPair,
              wrong.createSigner,
            ),
          PasetoError,
          `createSigner must give a signer of ${v.alg}`,
        );
        // The signer which is not taken is destroyed.
        assertEquals(wrong.calls.destroyed, 1);
        await assertRejects(
          () =>
            v.createSigner(
              secretKey(v, seed),
              wrong.deriveKeyPair,
              wrong.createSigner,
            ),
          PasetoError,
        );
      });

      it("should reject what is not a key pair or a signer of the parameter set", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const seed = randomBytes(32);
        const pairs: unknown[] = [
          undefined,
          null,
          [],
          [new Uint8Array(v.pkSize - 1), new Uint8Array(32)],
          [new ArrayBuffer(v.pkSize), new Uint8Array(32)],
          [new Uint8Array(32), new Uint8Array(v.pkSize)],
          new Uint8Array(v.pkSize),
        ];
        for (const pair of pairs) {
          await assertRejects(
            () =>
              v.createSigner(
                secretKey(v, seed),
                () => Promise.resolve(pair as [Uint8Array, Uint8Array]),
                toy.createSigner,
              ),
            PasetoError,
            "deriveKeyPair must give a public key",
          );
        }
        const signers: unknown[] = [
          undefined,
          null,
          {},
          { sign: () => new Uint8Array(v.sigSize) },
          { alg: "", sign: () => new Uint8Array(v.sigSize) },
          { alg: v.alg.toLowerCase(), sign: () => new Uint8Array(v.sigSize) },
          { alg: "ML-DSA-65", sign: () => new Uint8Array(v.sigSize) },
          { alg: "none", sign: () => new Uint8Array(v.sigSize) },
        ];
        for (const signer of signers) {
          await assertRejects(
            () =>
              v.createSigner(
                secretKey(v, seed),
                toy.deriveKeyPair,
                () => Promise.resolve(signer as { alg: string; sign: never }),
              ),
            PasetoError,
            `createSigner must give a signer of ${v.alg}`,
          );
        }
      });

      it("should throw what the functions throw as it is", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const seed = randomBytes(32);
        const error = new RangeError("not today");
        const failing = () => Promise.reject(error);
        assertEquals(
          await assertRejects(() =>
            v.createSigner(secretKey(v, seed), failing, toy.createSigner)
          ),
          error,
        );
        assertEquals(
          await assertRejects(() =>
            v.createSigner(secretKey(v, seed), toy.deriveKeyPair, failing)
          ),
          error,
        );
        const signer = await v.createSigner(
          secretKey(v, seed),
          toy.deriveKeyPair,
          (sk) => {
            sk.fill(0);
            return Promise.resolve({
              alg: v.alg,
              sign: () => {
                throw error;
              },
            });
          },
        );
        assertEquals(
          await assertRejects(() => signer.sign(utf8("hello"))),
          error,
        );
      });
    });

    describe("sign", () => {
      it("should reject a signature which is not one of the parameter set", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const signatures: unknown[] = [
          undefined,
          null,
          new Uint8Array(v.sigSize - 1),
          new Uint8Array(v.sigSize + 1),
          new Uint8Array(other.sigSize),
          new Uint8Array(0),
          // What the Web Cryptography API gives.
          new ArrayBuffer(v.sigSize),
          "s".repeat(v.sigSize),
        ];
        for (const sig of signatures) {
          const signer = await v.createSigner(
            secretKey(v, randomBytes(32)),
            toy.deriveKeyPair,
            () =>
              Promise.resolve({ alg: v.alg, sign: () => sig as Uint8Array }),
          );
          await assertRejects(
            () => signer.sign(utf8("hello")),
            PasetoError,
            `the signature must be a Uint8Array of ${v.sigSize} octets`,
          );
        }
      });

      it("should reject a payload which is not a Uint8Array", async () => {
        const { toy, signer } = await setup();
        const payloads: unknown[] = [
          undefined,
          null,
          "hello",
          new ArrayBuffer(8),
          new Uint16Array(8),
          [1, 2, 3],
          { sub: "alice" },
        ];
        for (const payload of payloads) {
          await assertRejects(
            () => signer.sign(payload as Uint8Array),
            PasetoError,
            "payload must be a Uint8Array",
          );
        }
        // Nothing is signed.
        assertEquals(toy.calls.signed.length, 0);
      });

      it("should reject options which are not valid", async () => {
        const { signer } = await setup();
        const payload = utf8("hello");
        for (const opts of [null, "footer", 1, true]) {
          await assertRejects(
            () => signer.sign(payload, opts as unknown as undefined),
            PasetoError,
            "opts must be an object",
          );
        }
        for (const value of NOT_BYTES) {
          await assertRejects(
            () => signer.sign(payload, { footer: value as Uint8Array }),
            PasetoError,
            "footer must be a Uint8Array",
          );
          await assertRejects(
            () =>
              signer.sign(payload, { implicitAssertion: value as Uint8Array }),
            PasetoError,
            "implicitAssertion must be a Uint8Array",
          );
        }
      });
    });

    describe("a verifier", () => {
      it("should tell the version and the purpose", async () => {
        const { verifier } = await setup();
        assertEquals(verifier.version, v.version);
        assertEquals(verifier.purpose, "public");
      });

      it("should give access to nothing but what it is", async () => {
        const { verifier } = await setup();
        assertEquals(Reflect.ownKeys(verifier).sort(), [
          "purpose",
          "verify",
          "version",
        ]);
        assertEquals(Object.isFrozen(verifier), true);
      });

      it("should hold a copy of the public key", async () => {
        const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
        const seed = randomBytes(32);
        const pk = toy.publicKeyOf(seed);
        const signer = await v.createSigner(
          secretKey(v, seed),
          toy.deriveKeyPair,
          toy.createSigner,
        );
        let given: Uint8Array | undefined;
        const createVerifier: CreateMlDsaVerifier = (key) => {
          given = key;
          return toy.createVerifier(key);
        };
        const verifier = await v.createVerifier(
          publicKey(v, pk),
          createVerifier,
        );
        // The public key which the key has, in an array which is not the
        // one of the tokens.
        assertEquals(given, pk);
        given!.fill(0);
        const res = await verifier.verify(await signer.sign(utf8("hello")));
        assertEquals(textOf(res.payload), "hello");
      });

      // A key is a PASERK of the type "public" of the version.
      const notPublicKey = `key must be a PASERK which is "k${
        v.version.slice(1)
      }.public." and ${v.pkSize} octets in base64url`;

      for (
        const size of [0, 32, v.pkSize - 1, v.pkSize + 1, other.pkSize, 1952]
      ) {
        it(`should reject a public key of ${size} octets`, async () => {
          const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
          await assertRejects(
            () =>
              v.createVerifier(
                publicKey(v, new Uint8Array(size)),
                toy.createVerifier,
              ),
            PasetoError,
            notPublicKey,
          );
        });
      }

      for (
        const [what, key] of notKeys(
          v.version,
          "public",
          sequence(v.pkSize, 0xe0),
        )
      ) {
        it(`should reject, for a key, ${what}`, async () => {
          let created = 0;
          const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
          await assertRejects(
            () =>
              v.createVerifier(key as string, (pk) => {
                created++;
                return toy.createVerifier(pk);
              }),
            PasetoError,
            notPublicKey,
          );
          // Before anything is called with it.
          assertEquals(created, 0);
        });
      }

      it("should reject a verifier of another parameter set", async () => {
        const pk = new Uint8Array(v.pkSize);
        const verifiers: unknown[] = [
          undefined,
          null,
          {},
          { verify: () => true },
          { alg: "", verify: () => true },
          { alg: other.alg, verify: () => true },
          { alg: "ML-DSA-65", verify: () => true },
          { alg: v.alg.toLowerCase(), verify: () => true },
          { alg: "none", verify: () => true },
        ];
        for (const verifier of verifiers) {
          await assertRejects(
            () =>
              v.createVerifier(
                publicKey(v, pk),
                () =>
                  Promise.resolve(verifier as { alg: string; verify: never }),
              ),
            PasetoError,
            `createVerifier must give a verifier of ${v.alg}`,
          );
        }
      });

      it("should throw what the function throws as it is", async () => {
        const error = new RangeError("not today");
        const pk = new Uint8Array(v.pkSize);
        assertEquals(
          await assertRejects(() =>
            v.createVerifier(publicKey(v, pk), () => Promise.reject(error))
          ),
          error,
        );
        const verifier = await v.createVerifier(publicKey(v, pk), () =>
          Promise.resolve({
            alg: v.alg,
            verify: () => {
              throw error;
            },
          }));
        const token = `${header}${
          referenceEncode(new Uint8Array(v.sigSize + 1))
        }`;
        assertEquals(await assertRejects(() => verifier.verify(token)), error);
      });
    });

    describe("verify", () => {
      const payload = utf8('{"data":"this is a signed message"}');
      const footer = utf8('{"kid":"test-key"}');
      const implicitAssertion = utf8("tenant:test");

      /** A token, and what verifies it. */
      async function signed(withFooter = true) {
        const all = await setup();
        const token = await all.signer.sign(payload, {
          footer: withFooter ? footer : undefined,
          implicitAssertion,
        });
        return { ...all, token };
      }

      it("should reject a token which is changed anywhere", async () => {
        const { verifier, token } = await signed();
        const [, , body, foot] = token.split(".");
        const decoded = referenceDecode(body);
        // An octet of the payload and of the signature, and the first and
        // the last ones.
        const positions = [
          0,
          payload.length - 1,
          payload.length,
          decoded.length - 1,
        ];
        for (const i of positions) {
          const changed = decoded.slice();
          changed[i] ^= 0x01;
          await assertRejects(
            () =>
              verifier.verify(
                `${header}${referenceEncode(changed)}.${foot}`,
                { implicitAssertion },
              ),
            PasetoError,
            "the signature is not valid",
          );
        }
        assertEquals(
          (await verifier.verify(token, { implicitAssertion })).payload,
          payload,
        );
      });

      it("should reject a token of another footer, assertion or key", async () => {
        const { toy, verifier, token } = await signed();
        const [, , body] = token.split(".");
        const tokens = [
          `${header}${body}`,
          `${header}${body}.${referenceEncode(utf8('{"kid":"test-kez"}'))}`,
        ];
        for (const value of tokens) {
          await assertRejects(
            () => verifier.verify(value, { implicitAssertion }),
            PasetoError,
            "the signature is not valid",
          );
        }
        for (const value of [undefined, utf8("tenant:tesu")]) {
          await assertRejects(
            () => verifier.verify(token, { implicitAssertion: value }),
            PasetoError,
            "the signature is not valid",
          );
        }
        const another = await v.createVerifier(
          publicKey(v, toy.publicKeyOf(randomBytes(32))),
          toy.createVerifier,
        );
        await assertRejects(
          () => another.verify(token, { implicitAssertion }),
          PasetoError,
          "the signature is not valid",
        );
      });

      it("should reject a signature which is valid for another public key than the one of the verifier", async () => {
        // A verifier of ML-DSA which verifies with another key than the one
        // which the tokens are verified together with: the public key is a
        // part of what is signed, so no token of either key is valid.
        const { toy, seed, signer } = await setup();
        const pk = toy.publicKeyOf(seed);
        const anotherPk = toy.publicKeyOf(randomBytes(32));
        const verifier = await v.createVerifier(
          publicKey(v, anotherPk),
          () => toy.createVerifier(pk),
        );
        await assertRejects(
          () => signer.sign(payload).then((token) => verifier.verify(token)),
          PasetoError,
          "the signature is not valid",
        );
      });

      it("should take nothing but true for a valid signature", async () => {
        const token = `${header}${
          referenceEncode(new Uint8Array(v.sigSize + 5))
        }`;
        const results: unknown[] = [
          false,
          undefined,
          null,
          1,
          "true",
          {},
          [],
          Promise.resolve(false),
          Promise.resolve(1),
        ];
        for (const result of results) {
          const verifier = await v.createVerifier(
            publicKey(v, new Uint8Array(v.pkSize)),
            () =>
              Promise.resolve({
                alg: v.alg,
                verify: () => result as boolean,
              }),
          );
          await assertRejects(
            () => verifier.verify(token),
            PasetoError,
            "the signature is not valid",
          );
        }
        for (const result of [true, Promise.resolve(true)]) {
          const verifier = await v.createVerifier(
            publicKey(v, new Uint8Array(v.pkSize)),
            () => Promise.resolve({ alg: v.alg, verify: () => result }),
          );
          assertEquals(
            (await verifier.verify(token)).payload,
            new Uint8Array(5),
          );
        }
      });

      it("should reject a token whose footer is not the one which is expected", async () => {
        const { toy, verifier, token } = await signed();
        const others = [
          new Uint8Array(0),
          utf8('{"kid":"test-kez"}'),
          utf8('{"kid":"test-key"} '),
        ];
        for (const value of others) {
          await assertRejects(
            () => verifier.verify(token, { implicitAssertion, footer: value }),
            PasetoError,
            "the footer is not the one which is expected",
          );
        }
        const none = await signed(false);
        await assertRejects(
          () => none.verifier.verify(none.token, { implicitAssertion, footer }),
          PasetoError,
          "the footer is not the one which is expected",
        );
        // Before the signature is verified.
        assertEquals(toy.calls.verified.length, 0);
        assertEquals(none.toy.calls.verified.length, 0);
      });

      it("should reject a token of another version or purpose", async () => {
        const { toy, verifier, token } = await signed();
        const rest = token.slice(header.length);
        const headers = [
          `${other.version}.public.`,
          `${v.version}.local.`,
          "v4.public.",
          "v3.public.",
          `${v.version.toUpperCase()}.public.`,
          `${v.version}.PUBLIC.`,
          `${v.version}c.public.`,
        ];
        for (const h of headers) {
          await assertRejects(
            () => verifier.verify(`${h}${rest}`, { implicitAssertion }),
            PasetoError,
            `token must begin with "${header}"`,
          );
        }
        assertEquals(toy.calls.verified.length, 0);
      });

      it("should reject what is not a token", async () => {
        const { toy, verifier, token } = await signed();
        const [, , body, foot] = token.split(".");
        const cases: [unknown, string][] = [
          [undefined, "token must be a string"],
          [null, "token must be a string"],
          [utf8(token), "token must be a string"],
          ["", "token must have three or four parts"],
          [`${body}.${foot}`, "token must have three or four parts"],
          [`${token}.${foot}`, "token must have three or four parts"],
          [`${token}.`, "token must have three or four parts"],
          [header, "token must have no empty part"],
          [`${header}${body}.`, "token must have no empty part"],
          [
            `${header}${body}=.${foot}`,
            "token must be in base64url without padding",
          ],
          [
            `${header}${body}.${foot}=`,
            "token must be in base64url without padding",
          ],
          [
            `${header}+${body.slice(1)}.${foot}`,
            "token must be in base64url without padding",
          ],
          [`${header}AA`, "token is too short"],
          [
            `${header}${referenceEncode(new Uint8Array(v.sigSize - 1))}`,
            "token is too short",
          ],
        ];
        for (const [value, message] of cases) {
          await assertRejects(
            () => verifier.verify(value as string, { implicitAssertion }),
            PasetoError,
            message,
          );
        }
        assertEquals(toy.calls.verified.length, 0);
      });

      it("should reject a token which is longer than maxLength", async () => {
        const { verifier, token } = await signed();
        await assertRejects(
          () =>
            verifier.verify(token, {
              implicitAssertion,
              maxLength: token.length - 1,
            }),
          PasetoError,
          `token must be at most ${token.length - 1} characters`,
        );
        for (const maxLength of [token.length, Infinity, undefined]) {
          const res = await verifier.verify(token, {
            implicitAssertion,
            maxLength,
          });
          assertEquals(res.payload, payload);
        }
      });

      it("should reject options which are not valid", async () => {
        const { verifier, token } = await signed();
        for (const opts of [null, "footer", 1, true]) {
          await assertRejects(
            () => verifier.verify(token, opts as unknown as undefined),
            PasetoError,
            "opts must be an object",
          );
        }
        for (const maxLength of [-1, 1.5, NaN, "1000", null]) {
          await assertRejects(
            () =>
              verifier.verify(token, {
                implicitAssertion,
                maxLength: maxLength as number,
              }),
            PasetoError,
            "maxLength must be a non-negative integer or Infinity",
          );
        }
        for (const value of NOT_BYTES) {
          await assertRejects(
            () => verifier.verify(token, { footer: value as Uint8Array }),
            PasetoError,
            "footer must be a Uint8Array",
          );
          await assertRejects(
            () =>
              verifier.verify(token, {
                implicitAssertion: value as Uint8Array,
              }),
            PasetoError,
            "implicitAssertion must be a Uint8Array",
          );
        }
      });
    });
  })
);

describe("the purpose public", () => {
  it("should not verify a token of the other version", async () => {
    // Keys of the toy, whose sizes are the ones of the version.
    for (
      const [a, b] of [[VERSIONS[0], VERSIONS[1]], [VERSIONS[1], VERSIONS[0]]]
    ) {
      const toyA = toyMlDsa(a.alg, a.pkSize, a.sigSize);
      const toyB = toyMlDsa(b.alg, b.pkSize, b.sigSize);
      const seed = randomBytes(32);
      const signer = await a.createSigner(
        secretKey(a, seed),
        toyA.deriveKeyPair,
        toyA.createSigner,
      );
      const verifier = await b.createVerifier(
        publicKey(b, toyB.publicKeyOf(seed)),
        toyB.createVerifier,
      );
      const token = await signer.sign(randomBytes(5000));
      await assertRejects(() => verifier.verify(token), PasetoError);
      const swapped = `${b.version}.public.${token.split(".")[2]}`;
      await assertRejects(() => verifier.verify(swapped), PasetoError);
    }
  });
});
