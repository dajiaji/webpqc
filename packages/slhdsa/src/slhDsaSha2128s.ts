import type {
  SlhDsaCreateOptions,
  SlhDsaSignerInterface,
  SlhDsaVerifierInterface,
} from "./interfaces.ts";
import { SLH_DSA_SHA2_128S } from "./params.ts";
import { Sha2Hash } from "./sha2Hash.ts";
import { Sha2SignHash } from "./sha2SignHash.ts";
import { deriveKeyPair, generateKeyPair } from "./slhDsaKeyGen.ts";
import { createSignerHandle } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/**
 * Generates a key pair of SLH-DSA-SHA2-128s (NIST security category 1,
 * small signatures).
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
 *   createSlhDsaSha2128sSigner,
 *   createSlhDsaSha2128sVerifier,
 *   generateSlhDsaSha2128sKeyPair,
 * } from "@webpqc/slhdsa";
 *
 * const [pk, sk] = await generateSlhDsaSha2128sKeyPair();
 *
 * const signer = await createSlhDsaSha2128sSigner(sk);
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createSlhDsaSha2128sVerifier(pk);
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateSlhDsaSha2128sKeyPair(
  opts?: SlhDsaCreateOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(SLH_DSA_SHA2_128S, Sha2Hash, opts);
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
 * @param sk A private key (64 octets).
 * @param opts Options: see {@link SlhDsaCreateOptions}.
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 */
export function createSlhDsaSha2128sSigner(
  sk: Uint8Array,
  opts?: SlhDsaCreateOptions,
): Promise<SlhDsaSignerInterface> {
  return createSignerHandle(SLH_DSA_SHA2_128S, Sha2SignHash, sk, opts);
}

/**
 * Creates an SLH-DSA-SHA2-128s (NIST security category 1, small signatures)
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
 * import { createSlhDsaSha2128sVerifier } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaSha2128sVerifier(pk);
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createSlhDsaSha2128sVerifier(
  pk: Uint8Array,
  opts?: SlhDsaCreateOptions,
): Promise<SlhDsaVerifierInterface> {
  return SlhDsaVerifier._create(SLH_DSA_SHA2_128S, Sha2Hash, pk, opts);
}
