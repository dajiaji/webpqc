import type {
  SlhDsaCreateOptions,
  SlhDsaSignerInterface,
  SlhDsaVerifierInterface,
} from "./interfaces.ts";
import { SLH_DSA_SHA2_128F } from "./params.ts";
import { Sha2Hash } from "./sha2Hash.ts";
import { Sha2SignHash } from "./sha2SignHash.ts";
import { deriveKeyPair, generateKeyPair } from "./slhDsaKeyGen.ts";
import { createSignerHandle } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/**
 * Generates a key pair of SLH-DSA-SHA2-128f (NIST security category 1,
 * fast signing).
 *
 * The public key and the private key are 32 and 64 octets in length
 * respectively.
 *
 * The runtime's Web Cryptography API generates the key pair if it is
 * delegated to and has SLH-DSA, and this implementation otherwise.
 *
 * @param opts Options: see {@link SlhDsaCreateOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaSha2128fSigner,
 *   createSlhDsaSha2128fVerifier,
 *   generateSlhDsaSha2128fKeyPair,
 * } from "@webpqc/slhdsa";
 *
 * const [pk, sk] = await generateSlhDsaSha2128fKeyPair();
 *
 * const signer = await createSlhDsaSha2128fSigner(sk);
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createSlhDsaSha2128fVerifier(pk);
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateSlhDsaSha2128fKeyPair(
  opts?: SlhDsaCreateOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(SLH_DSA_SHA2_128F, Sha2Hash, opts);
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
 * @param sk A private key (64 octets).
 * @param opts Options: see {@link SlhDsaCreateOptions}.
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 */
export function createSlhDsaSha2128fSigner(
  sk: Uint8Array,
  opts?: SlhDsaCreateOptions,
): Promise<SlhDsaSignerInterface> {
  return createSignerHandle(SLH_DSA_SHA2_128F, Sha2SignHash, sk, opts);
}

/**
 * Creates an SLH-DSA-SHA2-128f (NIST security category 1, fast signing)
 * verifier which holds a public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @param pk A public key (32 octets).
 * @param opts Options: see {@link SlhDsaCreateOptions}.
 * @returns A promise that resolves to an {@link SlhDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createSlhDsaSha2128fVerifier } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaSha2128fVerifier(pk);
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createSlhDsaSha2128fVerifier(
  pk: Uint8Array,
  opts?: SlhDsaCreateOptions,
): Promise<SlhDsaVerifierInterface> {
  return SlhDsaVerifier._create(SLH_DSA_SHA2_128F, Sha2Hash, pk, opts);
}
