// The tokens of the purpose "public" with ML-DSA of @webpqc/mldsa: the test
// vectors of the specification, and what an application does with the two
// packages. It is not one of the tests which dnt runs on Node.js
// (test/*.test.ts), as they must not import anything out of the package.

import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import * as ml from "@webpqc/mldsa";

import {
  type CreateMlDsaSigner,
  type CreateMlDsaVerifier,
  decodeFooter,
  type DeriveMlDsaKeyPair,
  PasetoError,
  signClaims,
  verifyClaims,
} from "../../mod.ts";
import {
  bytesToHex,
  hexToBytes,
  publicKey,
  randomBytes,
  referenceDecode,
  secretKey,
  textOf,
  utf8,
  VERSIONS,
} from "../utils.ts";
import {
  type KeyVector,
  loadKeyVectors,
  loadVectors,
  type Vector,
} from "../vectors.ts";

/** The functions of @webpqc/mldsa for the parameter set of a version. */
interface MlDsa {
  deriveKeyPair: DeriveMlDsaKeyPair;
  createSigner: typeof ml.createMlDsa87Signer;
  createVerifier: CreateMlDsaVerifier;
  generateKeyPair: () => Promise<[Uint8Array, Uint8Array]>;
}

const ML_DSA: Record<string, MlDsa> = {
  v5: {
    deriveKeyPair: (seed: Uint8Array) =>
      ml.deriveMlDsa87KeyPair(seed, { fallback: ml.mlDsa87KeyGen }),
    createSigner: (sk: Uint8Array) =>
      ml.createMlDsa87Signer(sk, { fallback: ml.mlDsa87Sign }),
    createVerifier: (pk: Uint8Array) =>
      ml.createMlDsa87Verifier(pk, { fallback: ml.mlDsa87Verify }),
    generateKeyPair: () =>
      ml.generateMlDsa87KeyPair({ fallback: ml.mlDsa87KeyGen }),
  },
  v6: {
    deriveKeyPair: (seed: Uint8Array) =>
      ml.deriveMlDsa44KeyPair(seed, { fallback: ml.mlDsa44KeyGen }),
    createSigner: (sk: Uint8Array) =>
      ml.createMlDsa44Signer(sk, { fallback: ml.mlDsa44Sign }),
    createVerifier: (pk: Uint8Array) =>
      ml.createMlDsa44Verifier(pk, { fallback: ml.mlDsa44Verify }),
    generateKeyPair: () =>
      ml.generateMlDsa44KeyPair({ fallback: ml.mlDsa44KeyGen }),
  },
};

const VECTORS = new Map<string, Vector[]>();
for (const { version } of VERSIONS) {
  VECTORS.set(
    version,
    (await loadVectors(version)).filter((v) => v["public-key"] !== undefined),
  );
}

const KEY_VECTORS = new Map<string, KeyVector[]>();
for (const { version } of VERSIONS) {
  for (const type of ["secret", "public"]) {
    KEY_VECTORS.set(`${version}.${type}`, await loadKeyVectors(version, type));
  }
}

VERSIONS.forEach((v) =>
  describe(`${v.version}.public with @webpqc/mldsa`, () => {
    const header = `${v.version}.public.`;
    const mldsa = ML_DSA[v.version];
    const vectors = VECTORS.get(v.version)!;
    const accepted = vectors.filter((t) => !t["expect-fail"]);
    const rejected = vectors.filter((t) => t["expect-fail"]);

    /**
     * A signer which signs with `rnd` of FIPS 204 which is given, as only
     * the test vectors do: the signers of the package are given no options,
     * so that ML-DSA takes a fresh random one (the hedged variant).
     */
    const signerWith = (rnd: Uint8Array): CreateMlDsaSigner => async (sk) => {
      const signer = await mldsa.createSigner(sk);
      return {
        alg: signer.alg,
        sign: (msg) => signer.sign(msg, { seed: rnd }),
        destroy: () => signer.destroy(),
      };
    };

    describe("test vectors", () => {
      it("should have the tests of the purpose", () => {
        assertEquals(accepted.length, 5);
        assertEquals(rejected.length, 10);
      });

      accepted.forEach((t) =>
        describe(t.name, () => {
          const seed = hexToBytes(t["secret-key"]!);
          const pk = hexToBytes(t["public-key"]!);
          const implicitAssertion = utf8(t["implicit-assertion"]);
          const footer = utf8(t.footer);

          it("should have the keys of the parameter set", async () => {
            assertEquals(seed.length, 32);
            assertEquals(pk.length, v.pkSize);
            // The private key is the seed, which the public key is of.
            const [derived] = await mldsa.deriveKeyPair(seed);
            assertEquals(bytesToHex(derived), t["public-key"]);
          });

          it("should verify the token", async () => {
            const verifier = await v.createVerifier(
              publicKey(v, pk),
              mldsa.createVerifier,
            );
            const res = await verifier.verify(t.token, { implicitAssertion });
            assertEquals(res.payload, utf8(t.payload!));
            assertEquals(res.footer, footer);
            assertEquals(
              (await verifier.verify(t.token, { implicitAssertion, footer }))
                .payload,
              utf8(t.payload!),
            );
          });

          it("should give the token for the randomness", async () => {
            const signer = await v.createSigner(
              secretKey(v, seed),
              mldsa.deriveKeyPair,
              signerWith(hexToBytes(t["signing-randomness"]!)),
            );
            assertEquals(
              await signer.sign(utf8(t.payload!), {
                footer,
                implicitAssertion,
              }),
              t.token,
            );
          });
        })
      );

      rejected.forEach((t) =>
        it(`should reject ${t.name}: ${t.comment}`, async () => {
          const verifier = await v.createVerifier(
            publicKey(v, hexToBytes(t["public-key"]!)),
            mldsa.createVerifier,
          );
          await assertRejects(
            () =>
              verifier.verify(t.token, {
                implicitAssertion: utf8(t["implicit-assertion"]),
              }),
            PasetoError,
          );
        })
      );
    });

    describe("sign and verify", () => {
      it("should round-trip a payload with a key pair which is generated", async () => {
        // The private key which the functions generate is the seed.
        const [pk, seed] = await mldsa.generateKeyPair();
        assertEquals(seed.length, 32);
        // The keys, as an application makes them of the key pair.
        const signer = await v.createSigner(
          v.encodeSecretKey(seed),
          mldsa.deriveKeyPair,
          mldsa.createSigner,
        );
        const verifier = await v.createVerifier(
          v.encodePublicKey(pk),
          mldsa.createVerifier,
        );
        const payload = utf8("PASETO ☃\u0000message");
        const footer = utf8('{"kid":"test-key"}');
        const implicitAssertion = utf8("tenant:test");
        const token = await signer.sign(payload, { footer, implicitAssertion });

        assertEquals(token.startsWith(header), true);
        assertEquals(
          referenceDecode(token.split(".")[2]).length,
          payload.length + v.sigSize,
        );
        assertEquals(decodeFooter(token), footer);
        const res = await verifier.verify(token, { implicitAssertion, footer });
        assertEquals(res.payload, payload);
        assertEquals(res.footer, footer);
        signer.destroy();
        await assertRejects(() => signer.sign(payload), PasetoError);
      });

      it("should sign with fresh randomness each time", async () => {
        const seed = randomBytes(32);
        const [pk] = await mldsa.deriveKeyPair(seed);
        const signer = await v.createSigner(
          secretKey(v, seed),
          mldsa.deriveKeyPair,
          mldsa.createSigner,
        );
        const verifier = await v.createVerifier(
          publicKey(v, pk),
          mldsa.createVerifier,
        );
        const payload = utf8("hello");
        const first = await signer.sign(payload);
        const second = await signer.sign(payload);
        assertNotEquals(first, second);
        assertEquals((await verifier.verify(first)).payload, payload);
        assertEquals((await verifier.verify(second)).payload, payload);
      });

      it("should reject a token which is changed, or of another key", async () => {
        const seed = randomBytes(32);
        const [pk] = await mldsa.deriveKeyPair(seed);
        const signer = await v.createSigner(
          secretKey(v, seed),
          mldsa.deriveKeyPair,
          mldsa.createSigner,
        );
        const verifier = await v.createVerifier(
          publicKey(v, pk),
          mldsa.createVerifier,
        );
        const payload = utf8('{"sub":"alice"}');
        const implicitAssertion = utf8("assertion");
        const token = await signer.sign(payload, { implicitAssertion });
        const body = referenceDecode(token.split(".")[2]);

        for (
          const i of [0, payload.length - 1, payload.length, body.length - 1]
        ) {
          const changed = body.slice();
          changed[i] ^= 0x01;
          let binary = "";
          for (const b of changed) {
            binary += String.fromCharCode(b);
          }
          const encoded = btoa(binary)
            .replaceAll("+", "-")
            .replaceAll("/", "_")
            .replaceAll("=", "");
          await assertRejects(
            () => verifier.verify(`${header}${encoded}`, { implicitAssertion }),
            PasetoError,
            "the signature is not valid",
          );
        }
        await assertRejects(
          () => verifier.verify(token),
          PasetoError,
          "the signature is not valid",
        );
        await assertRejects(
          () => verifier.verify(`${token}.Zm9v`, { implicitAssertion }),
          PasetoError,
          "the signature is not valid",
        );
        const [another] = await mldsa.generateKeyPair();
        const other = await v.createVerifier(
          publicKey(v, another),
          mldsa.createVerifier,
        );
        await assertRejects(
          () => other.verify(token, { implicitAssertion }),
          PasetoError,
          "the signature is not valid",
        );
        assertEquals(
          (await verifier.verify(token, { implicitAssertion })).payload,
          payload,
        );
      });

      it("should sign and verify claims", async () => {
        const [pk, seed] = await mldsa.generateKeyPair();
        const signer = await v.createSigner(
          secretKey(v, seed),
          mldsa.deriveKeyPair,
          mldsa.createSigner,
        );
        const verifier = await v.createVerifier(
          publicKey(v, pk),
          mldsa.createVerifier,
        );
        const token = await signClaims(signer, {
          iss: "https://issuer.example",
          sub: "alice",
          aud: "https://app.example",
        }, { expiresIn: 300 });
        const { claims } = await verifyClaims(verifier, token, {
          issuer: "https://issuer.example",
          audience: "https://app.example",
        });
        assertEquals(claims.sub, "alice");
        assertEquals(typeof claims.exp, "string");
        await assertRejects(
          () =>
            verifyClaims(verifier, token, {
              audience: "https://other.example",
            }),
          PasetoError,
          '"aud" must be "https://other.example"',
        );
        // The payload of a test vector is claims which have expired.
        assertEquals(
          textOf((await verifier.verify(token)).payload).startsWith(
            '{"iss":"https://issuer.example"',
          ),
          true,
        );
      });

      it("should reject the functions of another parameter set", async () => {
        const seed = randomBytes(32);
        const others: [
          DeriveMlDsaKeyPair,
          CreateMlDsaSigner,
          CreateMlDsaVerifier,
        ][] = [
          [
            ml.deriveMlDsa65KeyPair,
            ml.createMlDsa65Signer,
            ml.createMlDsa65Verifier,
          ],
          v.version === "v5"
            ? [
              ml.deriveMlDsa44KeyPair,
              ml.createMlDsa44Signer,
              ml.createMlDsa44Verifier,
            ]
            : [
              ml.deriveMlDsa87KeyPair,
              ml.createMlDsa87Signer,
              ml.createMlDsa87Verifier,
            ],
        ];
        for (const [deriveKeyPair, createSigner, createVerifier] of others) {
          await assertRejects(
            () =>
              v.createSigner(secretKey(v, seed), deriveKeyPair, createSigner),
            PasetoError,
            `deriveKeyPair must give a public key of ${v.alg}`,
          );
          await assertRejects(
            () =>
              v.createSigner(
                secretKey(v, seed),
                deriveKeyPair,
                mldsa.createSigner,
              ),
            PasetoError,
            `deriveKeyPair must give a public key of ${v.alg}`,
          );
          await assertRejects(
            () =>
              v.createSigner(
                secretKey(v, seed),
                mldsa.deriveKeyPair,
                createSigner,
              ),
            PasetoError,
            `createSigner must give a signer of ${v.alg}`,
          );
          const [pk] = await mldsa.deriveKeyPair(seed);
          // What ML-DSA of the other parameter set throws for the key is
          // thrown as it is, which is not a PasetoError.
          const error = await assertRejects(() =>
            v.createVerifier(publicKey(v, pk), createVerifier)
          );
          assertEquals(error instanceof Error, true);
        }
      });
    });
  })
);

describe("the test vectors of PASERK", () => {
  // The tests of "secret" have the public key of the seed, which is the key
  // of the test of "public" of the same number.
  VERSIONS.forEach((v) =>
    describe(`k${v.version.slice(1)}.secret and k${v.version.slice(1)}.public`, () => {
      const mldsa = ML_DSA[v.version];
      const secret = KEY_VECTORS.get(`${v.version}.secret`)!.filter((t) =>
        !t["expect-fail"]
      );
      const pub = KEY_VECTORS.get(`${v.version}.public`)!.filter((t) =>
        !t["expect-fail"]
      );

      it("should have the tests of the two types", () => {
        assertEquals(secret.length, 4);
        assertEquals(pub.length, 4);
      });

      secret.forEach((t, i) =>
        it(`should sign with ${t.name} what ${pub[i].name} verifies`, async () => {
          const seed = hexToBytes(t.key!);
          const [pk] = await mldsa.deriveKeyPair(seed);
          assertEquals(bytesToHex(pk), t["public-key"]);
          assertEquals(pub[i].key, t["public-key"]);
          assertEquals(v.encodeSecretKey(seed), t.paserk);
          assertEquals(v.encodePublicKey(pk), pub[i].paserk);

          const signer = await v.createSigner(
            t.paserk,
            mldsa.deriveKeyPair,
            mldsa.createSigner,
          );
          const token = await signer.sign(utf8("hello"));
          const verifier = await v.createVerifier(
            pub[i].paserk,
            mldsa.createVerifier,
          );
          assertEquals(textOf((await verifier.verify(token)).payload), "hello");
          // Not the public key of another test.
          const another = await v.createVerifier(
            pub[(i + 1) % pub.length].paserk,
            mldsa.createVerifier,
          );
          await assertRejects(() => another.verify(token), PasetoError);
        })
      );
    })
  );
});

describe("the test vectors whose payloads are claims", () => {
  // "exp" of the claims of the tests S-2 is 2030-01-01T00:00:00+00:00.
  VERSIONS.forEach((v) =>
    it(`should be accepted until they expire: ${v.version}.public`, async () => {
      const name = `${v.version.slice(1)}-S-2`;
      const t = VECTORS.get(v.version)!.find((t) => t.name === name)!;
      const verifier = await v.createVerifier(
        publicKey(v, hexToBytes(t["public-key"]!)),
        ML_DSA[v.version].createVerifier,
      );
      for (const now of ["2029-12-31T23:59:59Z", "2030-01-01T00:00:00Z"]) {
        const { claims } = await verifyClaims(verifier, t.token, { now });
        assertEquals(claims, JSON.parse(t.payload!));
      }
      await assertRejects(
        () => verifyClaims(verifier, t.token, { now: "2030-01-01T00:00:01Z" }),
        PasetoError,
        'the token has expired ("exp")',
      );
      // By the clock of the runtime, if it is after then.
      if (Date.now() > Date.UTC(2030, 0, 1)) {
        await assertRejects(
          () => verifyClaims(verifier, t.token),
          PasetoError,
          'the token has expired ("exp")',
        );
      }
    })
  );
});
