import { createSignerHandle } from "./fnDsaSigner.ts";
import { FnDsaVerifier } from "./fnDsaVerifier.ts";
import type {
  FnDsaKeyGenFallback,
  FnDsaKeyGenOptions,
  FnDsaSignerInterface,
  FnDsaSignerOptions,
  FnDsaSignFallback,
  FnDsaVerifierInterface,
  FnDsaVerifierOptions,
  FnDsaVerifyFallback,
} from "./interfaces.ts";
import { requireFallback } from "./fallback.ts";
import { deriveKeyPair, generateKeyPair } from "./fnDsaKeyGen.ts";
import { FN_DSA_512 } from "./params.ts";

// Keep the fallback initializers free of property reads for tree shaking.
const ALG = "FN-DSA-512";

/** TypeScript fallback for {@link generateFnDsa512KeyPair} and {@link deriveFnDsa512KeyPair}. */
export const fnDsa512KeyGen: FnDsaKeyGenFallback = /* @__PURE__ */ Object
  .freeze<FnDsaKeyGenFallback>({
    alg: ALG,
    _generateKeyPair: () => generateKeyPair(FN_DSA_512),
    _deriveKeyPair: (seed) => deriveKeyPair(FN_DSA_512, seed),
  });

/** TypeScript fallback for {@link createFnDsa512Signer}. */
export const fnDsa512Sign: FnDsaSignFallback = /* @__PURE__ */ Object.freeze<
  FnDsaSignFallback
>({
  alg: ALG,
  _signer: (sk) => createSignerHandle(FN_DSA_512, sk),
});

/** TypeScript fallback for {@link createFnDsa512Verifier}. */
export const fnDsa512Verify: FnDsaVerifyFallback = /* @__PURE__ */ Object
  .freeze<FnDsaVerifyFallback>({
    alg: ALG,
    _verifier: (pk) => FnDsaVerifier._create(FN_DSA_512, pk),
  });

/**
 * Generates a key pair of FN-DSA-512 (NIST security category 1).
 *
 * The public key is 897 octets in length, and the private key 1281 octets.
 *
 * @param opts Pass {@link fnDsa512KeyGen} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createFnDsa512Signer,
 *   createFnDsa512Verifier,
 *   generateFnDsa512KeyPair,
 *   fnDsa512KeyGen,
 *   fnDsa512Sign,
 *   fnDsa512Verify,
 * } from "@webpqc/fndsa";
 *
 * const [pk, sk] = await generateFnDsa512KeyPair({ fallback: fnDsa512KeyGen });
 *
 * const signer = await createFnDsa512Signer(sk, { fallback: fnDsa512Sign });
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createFnDsa512Verifier(pk, { fallback: fnDsa512Verify });
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export async function generateFnDsa512KeyPair(
  opts?: FnDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return await requireFallback(ALG, opts, "_generateKeyPair")
    ._generateKeyPair();
}

/**
 * Derives a key pair of FN-DSA-512 deterministically from a 48-octet seed.
 *
 * Unlike the other packages of webpqc, the private key is not the seed: it
 * is the encoded private key (1281 octets), as key generation takes much
 * longer than decoding a key.
 *
 * @param seed A 48-octet seed.
 * @param opts Pass {@link fnDsa512KeyGen} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export async function deriveFnDsa512KeyPair(
  seed: Uint8Array,
  opts?: FnDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return await requireFallback(ALG, opts, "_deriveKeyPair")
    ._deriveKeyPair(seed);
}

/**
 * Creates an FN-DSA-512 (NIST security category 1) signer which holds a
 * private key.
 *
 * The signature is 666 octets in length. Call `destroy()` of the signer to
 * erase the private key which it holds, when it is no longer needed.
 *
 * @param sk A private key (1281 octets).
 * @param opts Pass {@link fnDsa512Sign} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to an {@link FnDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createFnDsa512Signer,
 *   generateFnDsa512KeyPair,
 *   fnDsa512KeyGen,
 *   fnDsa512Sign,
 * } from "@webpqc/fndsa";
 *
 * const [_pk, sk] = await generateFnDsa512KeyPair({ fallback: fnDsa512KeyGen });
 * const signer = await createFnDsa512Signer(sk, { fallback: fnDsa512Sign });
 * const sig = await signer.sign(new TextEncoder().encode("hello world"));
 * signer.destroy();
 * ```
 */
export async function createFnDsa512Signer(
  sk: Uint8Array,
  opts?: FnDsaSignerOptions,
): Promise<FnDsaSignerInterface> {
  return await requireFallback(ALG, opts, "_signer")._signer(sk);
}

/**
 * Creates an FN-DSA-512 (NIST security category 1) verifier which holds a
 * public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @param pk A public key (897 octets).
 * @param opts Pass {@link fnDsa512Verify} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to an {@link FnDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createFnDsa512Verifier,
 *   fnDsa512Verify,
 * } from "@webpqc/fndsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createFnDsa512Verifier(pk, { fallback: fnDsa512Verify });
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export async function createFnDsa512Verifier(
  pk: Uint8Array,
  opts?: FnDsaVerifierOptions,
): Promise<FnDsaVerifierInterface> {
  return await requireFallback(ALG, opts, "_verifier")._verifier(
    pk,
  );
}
