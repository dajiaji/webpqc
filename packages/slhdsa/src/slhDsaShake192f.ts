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
import { SLH_DSA_SHAKE_192F } from "./params.ts";
import { ShakeHash } from "./shakeHash.ts";
import { deriveKeyPair, generateKeyPair } from "./slhDsaKeyGen.ts";
import { createSignerHandle } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/** TypeScript fallback for SLH-DSA-SHAKE-192f key generation. */
export const slhDsaShake192fKeyGen: SlhDsaKeyGenFallback =
  /* @__PURE__ */ Object.freeze<SlhDsaKeyGenFallback>({
    alg: "SLH-DSA-SHAKE-192f",
    _generateKeyPair: () => generateKeyPair(SLH_DSA_SHAKE_192F, ShakeHash),
  });

/** TypeScript fallback for SLH-DSA-SHAKE-192f signing. */
export const slhDsaShake192fSign: SlhDsaSignFallback = /* @__PURE__ */ Object
  .freeze<SlhDsaSignFallback>({
    alg: "SLH-DSA-SHAKE-192f",
    _signer: (sk) => createSignerHandle(SLH_DSA_SHAKE_192F, ShakeHash, sk),
    _check: (pk) => SlhDsaVerifier._create(SLH_DSA_SHAKE_192F, ShakeHash, pk),
  });

/** TypeScript fallback for SLH-DSA-SHAKE-192f verification. */
export const slhDsaShake192fVerify: SlhDsaVerifyFallback =
  /* @__PURE__ */ Object.freeze<SlhDsaVerifyFallback>({
    alg: "SLH-DSA-SHAKE-192f",
    _verifier: (pk) =>
      SlhDsaVerifier._create(SLH_DSA_SHAKE_192F, ShakeHash, pk),
  });

/**
 * Generates a key pair of SLH-DSA-SHAKE-192f (NIST security category 3,
 * fast signing).
 *
 * The public key and the private key are 48 and 96 octets in length
 * respectively.
 *
 * Uses Web Crypto only unless `slhDsaShake192fKeyGen` is supplied as `fallback`.
 *
 * @param opts See {@link SlhDsaKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake192fSigner,
 *   createSlhDsaShake192fVerifier,
 *   generateSlhDsaShake192fKeyPair,
 *   slhDsaShake192fKeyGen,
 *   slhDsaShake192fSign,
 *   slhDsaShake192fVerify,
 * } from "@webpqc/slhdsa";
 *
 * const [pk, sk] = await generateSlhDsaShake192fKeyPair({ fallback: slhDsaShake192fKeyGen });
 *
 * const signer = await createSlhDsaShake192fSigner(sk, { fallback: slhDsaShake192fSign });
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createSlhDsaShake192fVerifier(pk, { fallback: slhDsaShake192fVerify });
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateSlhDsaShake192fKeyPair(
  opts?: SlhDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generate(SLH_DSA_SHAKE_192F, opts);
}

/**
 * Derives a key pair of SLH-DSA-SHAKE-192f deterministically from a
 * 72-octet seed.
 *
 * @param seed A 72-octet seed (`SK.seed || SK.prf || PK.seed` in FIPS 205).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveSlhDsaShake192fKeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(SLH_DSA_SHAKE_192F, ShakeHash, seed);
}

/**
 * Creates an SLH-DSA-SHAKE-192f (NIST security category 3, fast signing)
 * signer which holds a private key.
 *
 * The signature is 35664 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * Use `slhDsaShake192fSign` as `fallback` to allow signing in TypeScript.
 * A supplied `seed` or `deterministic: true` requires it.
 *
 * @param sk A private key (96 octets).
 * @param opts See {@link SlhDsaSignerOptions}.
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 */
export function createSlhDsaShake192fSigner(
  sk: Uint8Array,
  opts?: SlhDsaSignerOptions,
): Promise<SlhDsaSignerInterface> {
  return createSigner(SLH_DSA_SHAKE_192F, sk, opts);
}

/**
 * Creates an SLH-DSA-SHAKE-192f (NIST security category 3, fast signing)
 * verifier which holds a public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * Uses Web Crypto only unless `slhDsaShake192fVerify` is supplied as `fallback`.
 *
 * @param pk A public key (48 octets).
 * @param opts See {@link SlhDsaVerifierOptions}.
 * @returns A promise that resolves to an {@link SlhDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake192fVerifier,
 *   slhDsaShake192fVerify,
 * } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaShake192fVerifier(pk, { fallback: slhDsaShake192fVerify });
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createSlhDsaShake192fVerifier(
  pk: Uint8Array,
  opts?: SlhDsaVerifierOptions,
): Promise<SlhDsaVerifierInterface> {
  return createVerifier(SLH_DSA_SHAKE_192F, pk, opts);
}
