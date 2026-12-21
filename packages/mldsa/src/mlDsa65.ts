import type {
  MlDsaKeyGenFallback,
  MlDsaKeyGenOptions,
  MlDsaSignerInterface,
  MlDsaSignerOptions,
  MlDsaSignFallback,
  MlDsaVerifierInterface,
  MlDsaVerifierOptions,
  MlDsaVerifyFallback,
} from "./interfaces.ts";
import { createSigner, createVerifier, derive, generate } from "./dsa.ts";
import { ML_DSA_65 } from "./params.ts";
import {
  deriveKeyPair,
  expandPrivateKey,
  generateKeyPair,
} from "./mlDsaKeyGen.ts";
import { createSignerHandle } from "./mlDsaSigner.ts";
import { createVerifierHandle } from "./mlDsaVerifier.ts";

/** TypeScript fallback for ML-DSA-65 key generation and derivation. */
export const mlDsa65KeyGen: MlDsaKeyGenFallback = /* @__PURE__ */ Object.freeze<
  MlDsaKeyGenFallback
>({
  alg: "ML-DSA-65",
  _generateKeyPair: () => generateKeyPair(ML_DSA_65),
  _deriveKeyPair: (seed) => deriveKeyPair(ML_DSA_65, seed),
});

/** TypeScript fallback for ML-DSA-65 signing. */
export const mlDsa65Sign: MlDsaSignFallback = /* @__PURE__ */ Object.freeze<
  MlDsaSignFallback
>({
  alg: "ML-DSA-65",
  _signer: (sk) => createSignerHandle(ML_DSA_65, sk),
});

/** TypeScript fallback for ML-DSA-65 verification. */
export const mlDsa65Verify: MlDsaVerifyFallback = /* @__PURE__ */ Object.freeze<
  MlDsaVerifyFallback
>({
  alg: "ML-DSA-65",
  _verifier: (pk) => createVerifierHandle(ML_DSA_65, pk),
});

/**
 * Generates a key pair of ML-DSA-65 (NIST security category 3).
 *
 * The private key is the 32-octet seed of FIPS 204, and the public key is
 * 1952 octets in length.
 *
 * Uses Web Crypto only unless `mlDsa65KeyGen` is supplied as `fallback`.
 *
 * @param opts See {@link MlDsaKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlDsa65Signer,
 *   createMlDsa65Verifier,
 *   generateMlDsa65KeyPair,
 *   mlDsa65KeyGen,
 *   mlDsa65Sign,
 *   mlDsa65Verify,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });
 *
 * const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createMlDsa65Verifier(pk, { fallback: mlDsa65Verify });
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateMlDsa65KeyPair(
  opts?: MlDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generate(ML_DSA_65, opts);
}

/**
 * Derives a key pair of ML-DSA-65 deterministically from a 32-octet seed.
 *
 * The private key is a copy of the seed, as the seed is the private key.
 *
 * Uses Web Crypto only unless `mlDsa65KeyGen` is supplied as `fallback`.
 *
 * @param seed A 32-octet seed (`xi` in FIPS 204).
 * @param opts Options for native derivation and the fallback.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveMlDsa65KeyPair(
  seed: Uint8Array,
  opts?: MlDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return derive(ML_DSA_65, seed, opts);
}

/**
 * Expands a private key of ML-DSA-65, which is a 32-octet seed, to the
 * expanded form of FIPS 204 (`skEncode`), which is 4032 octets in length.
 *
 * It is for interoperability with an implementation which needs the
 * expanded form. {@link createMlDsa65Signer} accepts the expanded form with a signing fallback.
 *
 * @param seed A 32-octet seed (`xi` in FIPS 204).
 * @returns A promise that resolves to the private key in the expanded form.
 */
export function expandMlDsa65PrivateKey(seed: Uint8Array): Promise<Uint8Array> {
  return expandPrivateKey(ML_DSA_65, seed);
}

/**
 * Creates an ML-DSA-65 (NIST security category 3) signer which holds a
 * private key.
 *
 * The signature is 3309 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * Use `mlDsa65Sign` as `fallback` to allow signing in TypeScript.
 * An expanded key or a signature with a supplied `seed` requires it.
 *
 * @param sk A 32-octet seed or a private key in the
 *   expanded form of FIPS 204 (4032 octets).
 * @param opts See {@link MlDsaSignerOptions}.
 * @returns A promise that resolves to an {@link MlDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlDsa65Signer,
 *   generateMlDsa65KeyPair,
 *   mlDsa65KeyGen,
 *   mlDsa65Sign,
 * } from "@webpqc/mldsa";
 *
 * const [_pk, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });
 * const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
 * const sig = await signer.sign(new TextEncoder().encode("hello world"));
 * signer.destroy();
 * ```
 */
export function createMlDsa65Signer(
  sk: Uint8Array,
  opts?: MlDsaSignerOptions,
): Promise<MlDsaSignerInterface> {
  return createSigner(ML_DSA_65, sk, opts);
}

/**
 * Creates an ML-DSA-65 (NIST security category 3) verifier which holds a
 * public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * Uses Web Crypto only unless `mlDsa65Verify` is supplied as `fallback`.
 *
 * @param pk A public key (1952 octets).
 * @param opts See {@link MlDsaVerifierOptions}.
 * @returns A promise that resolves to an {@link MlDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlDsa65Verifier,
 *   mlDsa65Verify,
 * } from "@webpqc/mldsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createMlDsa65Verifier(pk, { fallback: mlDsa65Verify });
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createMlDsa65Verifier(
  pk: Uint8Array,
  opts?: MlDsaVerifierOptions,
): Promise<MlDsaVerifierInterface> {
  return createVerifier(ML_DSA_65, pk, opts);
}
