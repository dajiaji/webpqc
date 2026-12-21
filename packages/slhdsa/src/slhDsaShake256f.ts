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
import { SLH_DSA_SHAKE_256F } from "./params.ts";
import { ShakeHash } from "./shakeHash.ts";
import { deriveKeyPair, generateKeyPair } from "./slhDsaKeyGen.ts";
import { createSignerHandle } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/** TypeScript fallback for SLH-DSA-SHAKE-256f key generation. */
export const slhDsaShake256fKeyGen: SlhDsaKeyGenFallback =
  /* @__PURE__ */ Object.freeze<SlhDsaKeyGenFallback>({
    alg: "SLH-DSA-SHAKE-256f",
    _generateKeyPair: () => generateKeyPair(SLH_DSA_SHAKE_256F, ShakeHash),
  });

/** TypeScript fallback for SLH-DSA-SHAKE-256f signing. */
export const slhDsaShake256fSign: SlhDsaSignFallback = /* @__PURE__ */ Object
  .freeze<SlhDsaSignFallback>({
    alg: "SLH-DSA-SHAKE-256f",
    _signer: (sk) => createSignerHandle(SLH_DSA_SHAKE_256F, ShakeHash, sk),
    _check: (pk) => SlhDsaVerifier._create(SLH_DSA_SHAKE_256F, ShakeHash, pk),
  });

/** TypeScript fallback for SLH-DSA-SHAKE-256f verification. */
export const slhDsaShake256fVerify: SlhDsaVerifyFallback =
  /* @__PURE__ */ Object.freeze<SlhDsaVerifyFallback>({
    alg: "SLH-DSA-SHAKE-256f",
    _verifier: (pk) =>
      SlhDsaVerifier._create(SLH_DSA_SHAKE_256F, ShakeHash, pk),
  });

/**
 * Generates a key pair of SLH-DSA-SHAKE-256f (NIST security category 5,
 * fast signing).
 *
 * The public key and the private key are 64 and 128 octets in length
 * respectively.
 *
 * Uses Web Crypto only unless `slhDsaShake256fKeyGen` is supplied as `fallback`.
 *
 * @param opts See {@link SlhDsaKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake256fSigner,
 *   createSlhDsaShake256fVerifier,
 *   generateSlhDsaShake256fKeyPair,
 *   slhDsaShake256fKeyGen,
 *   slhDsaShake256fSign,
 *   slhDsaShake256fVerify,
 * } from "@webpqc/slhdsa";
 *
 * const [pk, sk] = await generateSlhDsaShake256fKeyPair({ fallback: slhDsaShake256fKeyGen });
 *
 * const signer = await createSlhDsaShake256fSigner(sk, { fallback: slhDsaShake256fSign });
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createSlhDsaShake256fVerifier(pk, { fallback: slhDsaShake256fVerify });
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateSlhDsaShake256fKeyPair(
  opts?: SlhDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generate(SLH_DSA_SHAKE_256F, opts);
}

/**
 * Derives a key pair of SLH-DSA-SHAKE-256f deterministically from a
 * 96-octet seed.
 *
 * @param seed A 96-octet seed (`SK.seed || SK.prf || PK.seed` in FIPS 205).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveSlhDsaShake256fKeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(SLH_DSA_SHAKE_256F, ShakeHash, seed);
}

/**
 * Creates an SLH-DSA-SHAKE-256f (NIST security category 5, fast signing)
 * signer which holds a private key.
 *
 * The signature is 49856 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * Use `slhDsaShake256fSign` as `fallback` to allow signing in TypeScript.
 * A supplied `seed` or `deterministic: true` requires it.
 *
 * @param sk A private key (128 octets).
 * @param opts See {@link SlhDsaSignerOptions}.
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 */
export function createSlhDsaShake256fSigner(
  sk: Uint8Array,
  opts?: SlhDsaSignerOptions,
): Promise<SlhDsaSignerInterface> {
  return createSigner(SLH_DSA_SHAKE_256F, sk, opts);
}

/**
 * Creates an SLH-DSA-SHAKE-256f (NIST security category 5, fast signing)
 * verifier which holds a public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * Uses Web Crypto only unless `slhDsaShake256fVerify` is supplied as `fallback`.
 *
 * @param pk A public key (64 octets).
 * @param opts See {@link SlhDsaVerifierOptions}.
 * @returns A promise that resolves to an {@link SlhDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake256fVerifier,
 *   slhDsaShake256fVerify,
 * } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaShake256fVerifier(pk, { fallback: slhDsaShake256fVerify });
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createSlhDsaShake256fVerifier(
  pk: Uint8Array,
  opts?: SlhDsaVerifierOptions,
): Promise<SlhDsaVerifierInterface> {
  return createVerifier(SLH_DSA_SHAKE_256F, pk, opts);
}
