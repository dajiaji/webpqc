import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  type CreateMlDsaSigner,
  type CreateMlDsaVerifier,
  type DeriveMlDsaKeyPair,
  PasetoError,
  signClaims,
  verifyClaims,
} from "../mod.ts";
import {
  bytesToHex,
  hexToBytes,
  publicKey,
  randomBytes,
  referenceDecode,
  secretKey,
  utf8,
  VERSIONS,
} from "./utils.ts";
import { loadVectors, type Vector } from "./vectors.ts";

// The tokens of the purpose "public" with ML-DSA of the runtime (Modern
// Algorithms in the Web Cryptography API): the package is given the
// functions of ML-DSA, which may as well be the ones of the runtime. The
// tests of a version run if the runtime has its parameter set, and are
// reported as ignored otherwise: which runtime has which is on the status
// page of the repository.

type Format = "jwk" | "raw-public" | "raw-seed";

// The types of the runtimes do not have the formats yet.
const subtle = crypto.subtle as unknown as {
  exportKey(format: "jwk", key: CryptoKey): Promise<Record<string, unknown>>;
  importKey(
    format: Format,
    data: unknown,
    alg: { name: string },
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKey>;
};

/** The functions of ML-DSA which the package is given, of the runtime. */
interface Native {
  deriveKeyPair: DeriveMlDsaKeyPair;
  createSigner: CreateMlDsaSigner;
  createVerifier: CreateMlDsaVerifier;
}

/**
 * ML-DSA of the runtime for a parameter set. The private key is the seed
 * ("raw-seed"), the public key of a private one is "pub" of its JWK, and the
 * runtime signs with the empty context string when it is given none, and
 * gives the signature as an ArrayBuffer.
 */
function nativeOf(name: string): Native {
  return {
    deriveKeyPair: async (seed) => {
      const key = await subtle.importKey("raw-seed", seed, { name }, true, [
        "sign",
      ]);
      const jwk = await subtle.exportKey("jwk", key);
      return [referenceDecode(jwk.pub as string), seed.slice()];
    },
    createSigner: async (sk) => {
      const key = await subtle.importKey("raw-seed", sk, { name }, false, [
        "sign",
      ]);
      return {
        alg: name,
        sign: async (msg) =>
          new Uint8Array(
            await crypto.subtle.sign(
              { name },
              key,
              msg as Uint8Array<ArrayBuffer>,
            ),
          ),
      };
    },
    createVerifier: async (pk) => {
      const key = await subtle.importKey("raw-public", pk, { name }, false, [
        "verify",
      ]);
      return {
        alg: name,
        verify: (sig, msg) =>
          crypto.subtle.verify(
            { name },
            key,
            sig as Uint8Array<ArrayBuffer>,
            msg as Uint8Array<ArrayBuffer>,
          ),
      };
    },
  };
}

/** Whether the runtime has what the tests need of a parameter set. */
async function supports(name: string, pkSize: number): Promise<boolean> {
  try {
    const native = nativeOf(name);
    const seed = randomBytes(32);
    const [pk] = await native.deriveKeyPair(seed);
    const signer = await native.createSigner(seed);
    const verifier = await native.createVerifier(pk);
    const msg = utf8("probe");
    return pk.length === pkSize &&
      await verifier.verify(await signer.sign(msg), msg) === true;
  } catch {
    return false;
  }
}

// Probed before the tests are defined, to tell which of them to ignore.
const SUPPORTED = new Map<string, boolean>();
const VECTORS = new Map<string, Vector[]>();
for (const v of VERSIONS) {
  SUPPORTED.set(v.version, await supports(v.alg, v.pkSize));
  VECTORS.set(
    v.version,
    (await loadVectors(v.version)).filter((t) => t["public-key"] !== undefined),
  );
}

describe("Web Cryptography API", () => {
  VERSIONS.forEach((v) =>
    describe(`${v.version}.public with ${v.alg} of the runtime`, () => {
      const test = SUPPORTED.get(v.version) ? it : it.ignore;
      const native = nativeOf(v.alg);
      const vectors = VECTORS.get(v.version)!;

      test("should verify the tokens of the test vectors", async () => {
        const accepted = vectors.filter((t) => !t["expect-fail"]);
        assertEquals(accepted.length, 5);
        for (const t of accepted) {
          const verifier = await v.createVerifier(
            publicKey(v, hexToBytes(t["public-key"]!)),
            native.createVerifier,
          );
          const res = await verifier.verify(t.token, {
            implicitAssertion: utf8(t["implicit-assertion"]),
          });
          assertEquals(res.payload, utf8(t.payload!), t.name);
          assertEquals(res.footer, utf8(t.footer), t.name);
        }
      });

      test("should reject the tokens of the test vectors which are to be rejected", async () => {
        const rejected = vectors.filter((t) => t["expect-fail"]);
        assertEquals(rejected.length, 10);
        for (const t of rejected) {
          const verifier = await v.createVerifier(
            publicKey(v, hexToBytes(t["public-key"]!)),
            native.createVerifier,
          );
          await assertRejects(
            () =>
              verifier.verify(t.token, {
                implicitAssertion: utf8(t["implicit-assertion"]),
              }),
            PasetoError,
          );
        }
      });

      test("should derive the public keys of the test vectors", async () => {
        for (const t of vectors.filter((t) => !t["expect-fail"])) {
          const [pk] = await native.deriveKeyPair(
            hexToBytes(t["secret-key"]!),
          );
          assertEquals(bytesToHex(pk), t["public-key"], t.name);
        }
      });

      test("should sign tokens which it verifies", async () => {
        const seed = randomBytes(32);
        const [pk] = await native.deriveKeyPair(seed);
        const signer = await v.createSigner(
          secretKey(v, seed),
          native.deriveKeyPair,
          native.createSigner,
        );
        const verifier = await v.createVerifier(
          publicKey(v, pk),
          native.createVerifier,
        );
        const payload = utf8("PASETO ☃\u0000message");
        const footer = utf8('{"kid":"test-key"}');
        const implicitAssertion = utf8("tenant:test");
        const token = await signer.sign(payload, { footer, implicitAssertion });
        assertEquals(token.startsWith(`${v.version}.public.`), true);
        assertEquals(
          referenceDecode(token.split(".")[2]).length,
          payload.length + v.sigSize,
        );
        const res = await verifier.verify(token, { footer, implicitAssertion });
        assertEquals(res.payload, payload);
        assertEquals(res.footer, footer);
        // The hedged variant: another signature each time.
        assertNotEquals(
          await signer.sign(payload, { footer, implicitAssertion }),
          token,
        );
        await assertRejects(
          () => verifier.verify(token, { footer }),
          PasetoError,
          "the signature is not valid",
        );
        const [another] = await native.deriveKeyPair(randomBytes(32));
        const other = await v.createVerifier(
          publicKey(v, another),
          native.createVerifier,
        );
        await assertRejects(
          () => other.verify(token, { footer, implicitAssertion }),
          PasetoError,
          "the signature is not valid",
        );
      });

      test("should sign and verify claims", async () => {
        const seed = randomBytes(32);
        const [pk] = await native.deriveKeyPair(seed);
        const signer = await v.createSigner(
          secretKey(v, seed),
          native.deriveKeyPair,
          native.createSigner,
        );
        const verifier = await v.createVerifier(
          publicKey(v, pk),
          native.createVerifier,
        );
        const token = await signClaims(signer, { sub: "alice" });
        const { claims } = await verifyClaims(verifier, token, {
          subject: "alice",
        });
        assertEquals(claims.sub, "alice");
        signer.destroy();
        await assertRejects(
          () => signClaims(signer, { sub: "alice" }),
          PasetoError,
          "the signer is destroyed",
        );
      });
    })
  );
});
