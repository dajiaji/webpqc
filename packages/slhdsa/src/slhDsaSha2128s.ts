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
import { SLH_DSA_SHA2_128S } from "./params.ts";
import { Sha2Hash } from "./sha2Hash.ts";
import { Sha2SignHash } from "./sha2SignHash.ts";
import { deriveKeyPair, generateKeyPair } from "./slhDsaKeyGen.ts";
import { createSignerHandle } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/** TypeScript fallback for SLH-DSA-SHA2-128s key generation. */
export const slhDsaSha2128sKeyGen: SlhDsaKeyGenFallback = /* @__PURE__ */ Object
  .freeze<SlhDsaKeyGenFallback>({
    alg: "SLH-DSA-SHA2-128s",
    _generateKeyPair: () => generateKeyPair(SLH_DSA_SHA2_128S, Sha2Hash),
  });

/** TypeScript fallback for SLH-DSA-SHA2-128s signing. */
export const slhDsaSha2128sSign: SlhDsaSignFallback = /* @__PURE__ */ Object
  .freeze<SlhDsaSignFallback>({
    alg: "SLH-DSA-SHA2-128s",
    _signer: (sk) => createSignerHandle(SLH_DSA_SHA2_128S, Sha2SignHash, sk),
    _check: (pk) => SlhDsaVerifier._create(SLH_DSA_SHA2_128S, Sha2Hash, pk),
  });

/** TypeScript fallback for SLH-DSA-SHA2-128s verification. */
export const slhDsaSha2128sVerify: SlhDsaVerifyFallback = /* @__PURE__ */ Object
  .freeze<SlhDsaVerifyFallback>({
    alg: "SLH-DSA-SHA2-128s",
    _verifier: (pk) => SlhDsaVerifier._create(SLH_DSA_SHA2_128S, Sha2Hash, pk),
  });

/**
 * Generates a key pair of SLH-DSA-SHA2-128s (NIST security category 1,
 * small signatures).
 *
 * The public key and the private key are 32 and 64 octets in length
 * respectively.
 *
 * Uses Web Crypto only unless `slhDsaSha2128sKeyGen` is supplied as `fallback`.
 *
 * @param opts See {@link SlhDsaKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaSha2128sSigner,
 *   createSlhDsaSha2128sVerifier,
 *   generateSlhDsaSha2128sKeyPair,
 *   slhDsaSha2128sKeyGen,
 *   slhDsaSha2128sSign,
 *   slhDsaSha2128sVerify,
 * } from "@webpqc/slhdsa";
 *
 * const [pk, sk] = await generateSlhDsaSha2128sKeyPair({ fallback: slhDsaSha2128sKeyGen });
 *
 * const signer = await createSlhDsaSha2128sSigner(sk, { fallback: slhDsaSha2128sSign });
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createSlhDsaSha2128sVerifier(pk, { fallback: slhDsaSha2128sVerify });
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateSlhDsaSha2128sKeyPair(
  opts?: SlhDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generate(SLH_DSA_SHA2_128S, opts);
}

/**
 * Derives a key pair of SLH-DSA-SHA2-128s deterministically from a
 * 48-octet seed.
 *
 * @param seed A 48-octet seed (`SK.seed || SK.prf || PK.seed` in FIPS 205).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveSlhDsaSha2128sKeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(SLH_DSA_SHA2_128S, Sha2Hash, seed);
}

/**
 * Creates an SLH-DSA-SHA2-128s (NIST security category 1, small signatures)
 * signer which holds a private key.
 *
 * The signature is 7856 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * Use `slhDsaSha2128sSign` as `fallback` to allow signing in TypeScript.
 * A supplied `seed` or `deterministic: true` requires it.
 *
 * @param sk A private key (64 octets).
 * @param opts See {@link SlhDsaSignerOptions}.
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 */
export function createSlhDsaSha2128sSigner(
  sk: Uint8Array,
  opts?: SlhDsaSignerOptions,
): Promise<SlhDsaSignerInterface> {
  return createSigner(SLH_DSA_SHA2_128S, sk, opts);
}

/**
 * Creates an SLH-DSA-SHA2-128s (NIST security category 1, small signatures)
 * verifier which holds a public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * Uses Web Crypto only unless `slhDsaSha2128sVerify` is supplied as `fallback`.
 *
 * @param pk A public key (32 octets).
 * @param opts See {@link SlhDsaVerifierOptions}.
 * @returns A promise that resolves to an {@link SlhDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaSha2128sVerifier,
 *   slhDsaSha2128sVerify,
 * } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaSha2128sVerifier(pk, { fallback: slhDsaSha2128sVerify });
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createSlhDsaSha2128sVerifier(
  pk: Uint8Array,
  opts?: SlhDsaVerifierOptions,
): Promise<SlhDsaVerifierInterface> {
  return createVerifier(SLH_DSA_SHA2_128S, pk, opts);
}
