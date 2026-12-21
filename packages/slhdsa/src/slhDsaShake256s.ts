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
import { SLH_DSA_SHAKE_256S } from "./params.ts";
import { ShakeHash } from "./shakeHash.ts";
import { deriveKeyPair, generateKeyPair } from "./slhDsaKeyGen.ts";
import { createSignerHandle } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/** TypeScript fallback for SLH-DSA-SHAKE-256s key generation. */
export const slhDsaShake256sKeyGen: SlhDsaKeyGenFallback =
  /* @__PURE__ */ Object.freeze<SlhDsaKeyGenFallback>({
    alg: "SLH-DSA-SHAKE-256s",
    _generateKeyPair: () => generateKeyPair(SLH_DSA_SHAKE_256S, ShakeHash),
  });

/** TypeScript fallback for SLH-DSA-SHAKE-256s signing. */
export const slhDsaShake256sSign: SlhDsaSignFallback = /* @__PURE__ */ Object
  .freeze<SlhDsaSignFallback>({
    alg: "SLH-DSA-SHAKE-256s",
    _signer: (sk) => createSignerHandle(SLH_DSA_SHAKE_256S, ShakeHash, sk),
    _check: (pk) => SlhDsaVerifier._create(SLH_DSA_SHAKE_256S, ShakeHash, pk),
  });

/** TypeScript fallback for SLH-DSA-SHAKE-256s verification. */
export const slhDsaShake256sVerify: SlhDsaVerifyFallback =
  /* @__PURE__ */ Object.freeze<SlhDsaVerifyFallback>({
    alg: "SLH-DSA-SHAKE-256s",
    _verifier: (pk) =>
      SlhDsaVerifier._create(SLH_DSA_SHAKE_256S, ShakeHash, pk),
  });

/**
 * Generates a key pair of SLH-DSA-SHAKE-256s (NIST security category 5,
 * small signatures).
 *
 * The public key and the private key are 64 and 128 octets in length
 * respectively.
 *
 * Uses Web Crypto only unless `slhDsaShake256sKeyGen` is supplied as `fallback`.
 *
 * @param opts See {@link SlhDsaKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake256sSigner,
 *   createSlhDsaShake256sVerifier,
 *   generateSlhDsaShake256sKeyPair,
 *   slhDsaShake256sKeyGen,
 *   slhDsaShake256sSign,
 *   slhDsaShake256sVerify,
 * } from "@webpqc/slhdsa";
 *
 * const [pk, sk] = await generateSlhDsaShake256sKeyPair({ fallback: slhDsaShake256sKeyGen });
 *
 * const signer = await createSlhDsaShake256sSigner(sk, { fallback: slhDsaShake256sSign });
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createSlhDsaShake256sVerifier(pk, { fallback: slhDsaShake256sVerify });
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateSlhDsaShake256sKeyPair(
  opts?: SlhDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generate(SLH_DSA_SHAKE_256S, opts);
}

/**
 * Derives a key pair of SLH-DSA-SHAKE-256s deterministically from a
 * 96-octet seed.
 *
 * @param seed A 96-octet seed (`SK.seed || SK.prf || PK.seed` in FIPS 205).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveSlhDsaShake256sKeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(SLH_DSA_SHAKE_256S, ShakeHash, seed);
}

/**
 * Creates an SLH-DSA-SHAKE-256s (NIST security category 5, small signatures)
 * signer which holds a private key.
 *
 * The signature is 29792 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * Use `slhDsaShake256sSign` as `fallback` to allow signing in TypeScript.
 * A supplied `seed` or `deterministic: true` requires it.
 *
 * @param sk A private key (128 octets).
 * @param opts See {@link SlhDsaSignerOptions}.
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 */
export function createSlhDsaShake256sSigner(
  sk: Uint8Array,
  opts?: SlhDsaSignerOptions,
): Promise<SlhDsaSignerInterface> {
  return createSigner(SLH_DSA_SHAKE_256S, sk, opts);
}

/**
 * Creates an SLH-DSA-SHAKE-256s (NIST security category 5, small signatures)
 * verifier which holds a public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * Uses Web Crypto only unless `slhDsaShake256sVerify` is supplied as `fallback`.
 *
 * @param pk A public key (64 octets).
 * @param opts See {@link SlhDsaVerifierOptions}.
 * @returns A promise that resolves to an {@link SlhDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake256sVerifier,
 *   slhDsaShake256sVerify,
 * } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaShake256sVerifier(pk, { fallback: slhDsaShake256sVerify });
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createSlhDsaShake256sVerifier(
  pk: Uint8Array,
  opts?: SlhDsaVerifierOptions,
): Promise<SlhDsaVerifierInterface> {
  return createVerifier(SLH_DSA_SHAKE_256S, pk, opts);
}
