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
import { ML_DSA_87 } from "./params.ts";
import {
  deriveKeyPair,
  expandPrivateKey,
  generateKeyPair,
} from "./mlDsaKeyGen.ts";
import { createSignerHandle } from "./mlDsaSigner.ts";
import { createVerifierHandle } from "./mlDsaVerifier.ts";

/** TypeScript fallback for ML-DSA-87 key generation and derivation. */
export const mlDsa87KeyGen: MlDsaKeyGenFallback = /* @__PURE__ */ Object.freeze<
  MlDsaKeyGenFallback
>({
  alg: "ML-DSA-87",
  _generateKeyPair: () => generateKeyPair(ML_DSA_87),
  _deriveKeyPair: (seed) => deriveKeyPair(ML_DSA_87, seed),
});

/** TypeScript fallback for ML-DSA-87 signing. */
export const mlDsa87Sign: MlDsaSignFallback = /* @__PURE__ */ Object.freeze<
  MlDsaSignFallback
>({
  alg: "ML-DSA-87",
  _signer: (sk) => createSignerHandle(ML_DSA_87, sk),
});

/** TypeScript fallback for ML-DSA-87 verification. */
export const mlDsa87Verify: MlDsaVerifyFallback = /* @__PURE__ */ Object.freeze<
  MlDsaVerifyFallback
>({
  alg: "ML-DSA-87",
  _verifier: (pk) => createVerifierHandle(ML_DSA_87, pk),
});

/**
 * Generates a key pair of ML-DSA-87 (NIST security category 5).
 *
 * The private key is the 32-octet seed of FIPS 204, and the public key is
 * 2592 octets in length.
 *
 * Uses Web Crypto only unless `mlDsa87KeyGen` is supplied as `fallback`.
 *
 * @param opts See {@link MlDsaKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlDsa87Signer,
 *   createMlDsa87Verifier,
 *   generateMlDsa87KeyPair,
 *   mlDsa87KeyGen,
 *   mlDsa87Sign,
 *   mlDsa87Verify,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa87KeyPair({ fallback: mlDsa87KeyGen });
 *
 * const signer = await createMlDsa87Signer(sk, { fallback: mlDsa87Sign });
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createMlDsa87Verifier(pk, { fallback: mlDsa87Verify });
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateMlDsa87KeyPair(
  opts?: MlDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generate(ML_DSA_87, opts);
}

/**
 * Derives a key pair of ML-DSA-87 deterministically from a 32-octet seed.
 *
 * The private key is a copy of the seed, as the seed is the private key.
 *
 * Uses Web Crypto only unless `mlDsa87KeyGen` is supplied as `fallback`.
 *
 * @param seed A 32-octet seed (`xi` in FIPS 204).
 * @param opts Options for native derivation and the fallback.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveMlDsa87KeyPair(
  seed: Uint8Array,
  opts?: MlDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return derive(ML_DSA_87, seed, opts);
}

/**
 * Expands a private key of ML-DSA-87, which is a 32-octet seed, to the
 * expanded form of FIPS 204 (`skEncode`), which is 4896 octets in length.
 *
 * It is for interoperability with an implementation which needs the
 * expanded form. {@link createMlDsa87Signer} accepts the expanded form with a signing fallback.
 *
 * @param seed A 32-octet seed (`xi` in FIPS 204).
 * @returns A promise that resolves to the private key in the expanded form.
 */
export function expandMlDsa87PrivateKey(seed: Uint8Array): Promise<Uint8Array> {
  return expandPrivateKey(ML_DSA_87, seed);
}

/**
 * Creates an ML-DSA-87 (NIST security category 5) signer which holds a
 * private key.
 *
 * The signature is 4627 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * Use `mlDsa87Sign` as `fallback` to allow signing in TypeScript.
 * An expanded key or a signature with a supplied `seed` requires it.
 *
 * @param sk A 32-octet seed or a private key in the
 *   expanded form of FIPS 204 (4896 octets).
 * @param opts See {@link MlDsaSignerOptions}.
 * @returns A promise that resolves to an {@link MlDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlDsa87Signer,
 *   generateMlDsa87KeyPair,
 *   mlDsa87KeyGen,
 *   mlDsa87Sign,
 * } from "@webpqc/mldsa";
 *
 * const [_pk, sk] = await generateMlDsa87KeyPair({ fallback: mlDsa87KeyGen });
 * const signer = await createMlDsa87Signer(sk, { fallback: mlDsa87Sign });
 * const sig = await signer.sign(new TextEncoder().encode("hello world"));
 * signer.destroy();
 * ```
 */
export function createMlDsa87Signer(
  sk: Uint8Array,
  opts?: MlDsaSignerOptions,
): Promise<MlDsaSignerInterface> {
  return createSigner(ML_DSA_87, sk, opts);
}

/**
 * Creates an ML-DSA-87 (NIST security category 5) verifier which holds a
 * public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * Uses Web Crypto only unless `mlDsa87Verify` is supplied as `fallback`.
 *
 * @param pk A public key (2592 octets).
 * @param opts See {@link MlDsaVerifierOptions}.
 * @returns A promise that resolves to an {@link MlDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlDsa87Verifier,
 *   mlDsa87Verify,
 * } from "@webpqc/mldsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createMlDsa87Verifier(pk, { fallback: mlDsa87Verify });
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createMlDsa87Verifier(
  pk: Uint8Array,
  opts?: MlDsaVerifierOptions,
): Promise<MlDsaVerifierInterface> {
  return createVerifier(ML_DSA_87, pk, opts);
}
