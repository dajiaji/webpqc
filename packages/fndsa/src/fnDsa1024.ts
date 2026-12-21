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
import { FN_DSA_1024 } from "./params.ts";

// Keep the fallback initializers free of property reads for tree shaking.
const ALG = "FN-DSA-1024";

/** TypeScript fallback for {@link generateFnDsa1024KeyPair} and {@link deriveFnDsa1024KeyPair}. */
export const fnDsa1024KeyGen: FnDsaKeyGenFallback = /* @__PURE__ */ Object
  .freeze<FnDsaKeyGenFallback>({
    alg: ALG,
    _generateKeyPair: () => generateKeyPair(FN_DSA_1024),
    _deriveKeyPair: (seed) => deriveKeyPair(FN_DSA_1024, seed),
  });

/** TypeScript fallback for {@link createFnDsa1024Signer}. */
export const fnDsa1024Sign: FnDsaSignFallback = /* @__PURE__ */ Object.freeze<
  FnDsaSignFallback
>({
  alg: ALG,
  _signer: (sk) => createSignerHandle(FN_DSA_1024, sk),
});

/** TypeScript fallback for {@link createFnDsa1024Verifier}. */
export const fnDsa1024Verify: FnDsaVerifyFallback = /* @__PURE__ */ Object
  .freeze<FnDsaVerifyFallback>({
    alg: ALG,
    _verifier: (pk) => FnDsaVerifier._create(FN_DSA_1024, pk),
  });

/**
 * Generates a key pair of FN-DSA-1024 (NIST security category 5).
 *
 * The public key is 1793 octets in length, and the private key 2305 octets.
 *
 * @param opts Pass {@link fnDsa1024KeyGen} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createFnDsa1024Signer,
 *   createFnDsa1024Verifier,
 *   generateFnDsa1024KeyPair,
 *   fnDsa1024KeyGen,
 *   fnDsa1024Sign,
 *   fnDsa1024Verify,
 * } from "@webpqc/fndsa";
 *
 * const [pk, sk] = await generateFnDsa1024KeyPair({ fallback: fnDsa1024KeyGen });
 *
 * const signer = await createFnDsa1024Signer(sk, { fallback: fnDsa1024Sign });
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createFnDsa1024Verifier(pk, { fallback: fnDsa1024Verify });
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export async function generateFnDsa1024KeyPair(
  opts?: FnDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return await requireFallback(ALG, opts, "_generateKeyPair")
    ._generateKeyPair();
}

/**
 * Derives a key pair of FN-DSA-1024 deterministically from a 48-octet seed.
 *
 * Unlike the other packages of webpqc, the private key is not the seed: it
 * is the encoded private key (2305 octets), as key generation takes much
 * longer than decoding a key.
 *
 * @param seed A 48-octet seed.
 * @param opts Pass {@link fnDsa1024KeyGen} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export async function deriveFnDsa1024KeyPair(
  seed: Uint8Array,
  opts?: FnDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return await requireFallback(ALG, opts, "_deriveKeyPair")
    ._deriveKeyPair(seed);
}

/**
 * Creates an FN-DSA-1024 (NIST security category 5) signer which holds a
 * private key.
 *
 * The signature is 1280 octets in length. Call `destroy()` of the signer to
 * erase the private key which it holds, when it is no longer needed.
 *
 * @param sk A private key (2305 octets).
 * @param opts Pass {@link fnDsa1024Sign} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to an {@link FnDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createFnDsa1024Signer,
 *   generateFnDsa1024KeyPair,
 *   fnDsa1024KeyGen,
 *   fnDsa1024Sign,
 * } from "@webpqc/fndsa";
 *
 * const [_pk, sk] = await generateFnDsa1024KeyPair({ fallback: fnDsa1024KeyGen });
 * const signer = await createFnDsa1024Signer(sk, { fallback: fnDsa1024Sign });
 * const sig = await signer.sign(new TextEncoder().encode("hello world"));
 * signer.destroy();
 * ```
 */
export async function createFnDsa1024Signer(
  sk: Uint8Array,
  opts?: FnDsaSignerOptions,
): Promise<FnDsaSignerInterface> {
  return await requireFallback(ALG, opts, "_signer")._signer(sk);
}

/**
 * Creates an FN-DSA-1024 (NIST security category 5) verifier which holds a
 * public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @param pk A public key (1793 octets).
 * @param opts Pass {@link fnDsa1024Verify} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to an {@link FnDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createFnDsa1024Verifier,
 *   fnDsa1024Verify,
 * } from "@webpqc/fndsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createFnDsa1024Verifier(pk, { fallback: fnDsa1024Verify });
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export async function createFnDsa1024Verifier(
  pk: Uint8Array,
  opts?: FnDsaVerifierOptions,
): Promise<FnDsaVerifierInterface> {
  return await requireFallback(ALG, opts, "_verifier")._verifier(
    pk,
  );
}
