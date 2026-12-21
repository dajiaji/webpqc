// The keys of Version 6 as PASERK: what makes them out of octets. What reads
// them is ../key/read.ts, which the functions which take a key use.

import { paserkOf } from "../key/write.ts";

/**
 * Gives the key of "v6.local" for its 32 octets: the PASERK of the type
 * "local" of Version 6, which is "k6.local." and the octets in base64url,
 * and which {@link createV6Encryptor} and {@link createV6Decryptor} take.
 *
 * The octets are to be random, e.g. of `crypto.getRandomValues`, and the
 * ones of no other key. The PASERK tells what the key is for, and is what to
 * keep the key as. It is as secret as the octets, and a string cannot be
 * erased as they can.
 *
 * @param key The octets of a symmetric key (32 octets).
 * @returns The PASERK: "k6.local." and 43 characters.
 * @throws {PasetoError} if the octets are not a Uint8Array of 32 octets.
 *
 * @example
 *
 * ```ts
 * import { createV6Encryptor, encodeV6LocalKey } from "@webpqc/paseto";
 *
 * // "k6.local...."
 * const key = encodeV6LocalKey(crypto.getRandomValues(new Uint8Array(32)));
 * const encryptor = await createV6Encryptor(key);
 * encryptor.destroy();
 * ```
 */
export function encodeV6LocalKey(key: Uint8Array): string {
  return paserkOf("v6", "local", 32, key, "key");
}

/**
 * Gives the private key of "v6.public" for the seed of ML-DSA-44: the PASERK
 * of the type "secret" of Version 6, which is "k6.secret." and the seed in
 * base64url, and which {@link createV6Signer} takes.
 *
 * The seed is the private key which `generateMlDsa44KeyPair` of
 * `@webpqc/mldsa` gives, and not the private key of FIPS 204 which is
 * expanded from it. The PASERK is as secret as the seed, and a string cannot
 * be erased as the seed can.
 *
 * @param seed The seed of ML-DSA-44 (32 octets).
 * @returns The PASERK: "k6.secret." and 43 characters.
 * @throws {PasetoError} if the seed is not a Uint8Array of 32 octets.
 *
 * @example
 *
 * ```ts
 * import { encodeV6PublicKey, encodeV6SecretKey } from "@webpqc/paseto";
 * import {
 *   generateMlDsa44KeyPair,
 *   mlDsa44KeyGen,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa44KeyPair({ fallback: mlDsa44KeyGen });
 * const secretKey = encodeV6SecretKey(sk); // "k6.secret...."
 * const publicKey = encodeV6PublicKey(pk); // "k6.public...."
 * ```
 */
export function encodeV6SecretKey(seed: Uint8Array): string {
  return paserkOf("v6", "secret", 32, seed, "seed");
}

/**
 * Gives the public key of "v6.public" for the public key of ML-DSA-44: the
 * PASERK of the type "public" of Version 6, which is "k6.public." and the
 * public key in base64url, and which {@link createV6Verifier} takes.
 *
 * @param pk The public key of ML-DSA-44 (1312 octets).
 * @returns The PASERK: "k6.public." and 1,750 characters.
 * @throws {PasetoError} if the public key is not a Uint8Array of 1312
 *   octets.
 *
 * @example
 *
 * ```ts
 * import { createV6Verifier, encodeV6PublicKey } from "@webpqc/paseto";
 * import {
 *   createMlDsa44Verifier,
 *   mlDsa44Verify,
 * } from "@webpqc/mldsa";
 *
 * async function verifierOf(pk: Uint8Array) {
 *   // "k6.public...."
 *   const key = encodeV6PublicKey(pk);
 *   return await createV6Verifier(key, createMlDsa44Verifier);
 * }
 * ```
 */
export function encodeV6PublicKey(pk: Uint8Array): string {
  return paserkOf("v6", "public", 1312, pk, "pk");
}
