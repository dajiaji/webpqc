import type {
  SlhDsaKeyGenFallback,
  SlhDsaKeyGenOptions,
  SlhDsaSignerInterface,
  SlhDsaSignerOptions,
  SlhDsaSignFallback,
  SlhDsaVerifierInterface,
  SlhDsaVerifierOptions,
  SlhDsaVerifyFallback,
} from "./interfaces.ts";
import { createSigner, createVerifier, generate } from "./dsa.ts";
import { SLH_DSA_SHA2_128F } from "./params.ts";
import { Sha2Hash } from "./sha2Hash.ts";
import { Sha2SignHash } from "./sha2SignHash.ts";
import { deriveKeyPair, generateKeyPair } from "./slhDsaKeyGen.ts";
import { createSignerHandle } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/** TypeScript fallback for SLH-DSA-SHA2-128f key generation. */
export const slhDsaSha2128fKeyGen: SlhDsaKeyGenFallback = /* @__PURE__ */ Object
  .freeze<SlhDsaKeyGenFallback>({
    alg: "SLH-DSA-SHA2-128f",
    _generateKeyPair: () => generateKeyPair(SLH_DSA_SHA2_128F, Sha2Hash),
  });

/** TypeScript fallback for SLH-DSA-SHA2-128f signing. */
export const slhDsaSha2128fSign: SlhDsaSignFallback = /* @__PURE__ */ Object
  .freeze<SlhDsaSignFallback>({
    alg: "SLH-DSA-SHA2-128f",
    _signer: (sk) => createSignerHandle(SLH_DSA_SHA2_128F, Sha2SignHash, sk),
    _check: (pk) => SlhDsaVerifier._create(SLH_DSA_SHA2_128F, Sha2Hash, pk),
  });

/** TypeScript fallback for SLH-DSA-SHA2-128f verification. */
export const slhDsaSha2128fVerify: SlhDsaVerifyFallback = /* @__PURE__ */ Object
  .freeze<SlhDsaVerifyFallback>({
    alg: "SLH-DSA-SHA2-128f",
    _verifier: (pk) => SlhDsaVerifier._create(SLH_DSA_SHA2_128F, Sha2Hash, pk),
  });

/**
 * Generates a key pair of SLH-DSA-SHA2-128f (NIST security category 1,
 * fast signing).
 *
 * The public key and the private key are 32 and 64 octets in length
 * respectively.
 *
 * Uses Web Crypto only unless `slhDsaSha2128fKeyGen` is supplied as `fallback`.
 *
 * @param opts See {@link SlhDsaKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaSha2128fSigner,
 *   createSlhDsaSha2128fVerifier,
 *   generateSlhDsaSha2128fKeyPair,
 *   slhDsaSha2128fKeyGen,
 *   slhDsaSha2128fSign,
 *   slhDsaSha2128fVerify,
 * } from "@webpqc/slhdsa";
 *
 * const [pk, sk] = await generateSlhDsaSha2128fKeyPair({ fallback: slhDsaSha2128fKeyGen });
 *
 * const signer = await createSlhDsaSha2128fSigner(sk, { fallback: slhDsaSha2128fSign });
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createSlhDsaSha2128fVerifier(pk, { fallback: slhDsaSha2128fVerify });
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateSlhDsaSha2128fKeyPair(
  opts?: SlhDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generate(SLH_DSA_SHA2_128F, opts);
}

/**
 * Derives a key pair of SLH-DSA-SHA2-128f deterministically from a
 * 48-octet seed.
 *
 * @param seed A 48-octet seed (`SK.seed || SK.prf || PK.seed` in FIPS 205).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveSlhDsaSha2128fKeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(SLH_DSA_SHA2_128F, Sha2Hash, seed);
}

/**
 * Creates an SLH-DSA-SHA2-128f (NIST security category 1, fast signing)
 * signer which holds a private key.
 *
 * The signature is 17088 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * Use `slhDsaSha2128fSign` as `fallback` to allow signing in TypeScript.
 * A supplied `seed` or `deterministic: true` requires it.
 *
 * @param sk A private key (64 octets).
 * @param opts See {@link SlhDsaSignerOptions}.
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 */
export function createSlhDsaSha2128fSigner(
  sk: Uint8Array,
  opts?: SlhDsaSignerOptions,
): Promise<SlhDsaSignerInterface> {
  return createSigner(SLH_DSA_SHA2_128F, sk, opts);
}

/**
 * Creates an SLH-DSA-SHA2-128f (NIST security category 1, fast signing)
 * verifier which holds a public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * Uses Web Crypto only unless `slhDsaSha2128fVerify` is supplied as `fallback`.
 *
 * @param pk A public key (32 octets).
 * @param opts See {@link SlhDsaVerifierOptions}.
 * @returns A promise that resolves to an {@link SlhDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaSha2128fVerifier,
 *   slhDsaSha2128fVerify,
 * } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaSha2128fVerifier(pk, { fallback: slhDsaSha2128fVerify });
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createSlhDsaSha2128fVerifier(
  pk: Uint8Array,
  opts?: SlhDsaVerifierOptions,
): Promise<SlhDsaVerifierInterface> {
  return createVerifier(SLH_DSA_SHA2_128F, pk, opts);
}
