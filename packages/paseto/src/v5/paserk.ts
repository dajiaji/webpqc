// The keys of Version 5 as PASERK: what makes them out of octets. What reads
// them is ../key/read.ts, which the functions which take a key use.

import { paserkOf } from "../key/write.ts";

/**
 * Gives the key of "v5.local" for its 32 octets: the PASERK of the type
 * "local" of Version 5, which is "k5.local." and the octets in base64url,
 * and which {@link createV5Encryptor} and {@link createV5Decryptor} take.
 *
 * The octets are to be random, e.g. of `crypto.getRandomValues`, and the
 * ones of no other key. The PASERK tells what the key is for, and is what to
 * keep the key as. It is as secret as the octets, and a string cannot be
 * erased as they can.
 *
 * @param key The octets of a symmetric key (32 octets).
 * @returns The PASERK: "k5.local." and 43 characters.
 * @throws {PasetoError} if the octets are not a Uint8Array of 32 octets.
 *
 * @example
 *
 * ```ts
 * import { createV5Encryptor, encodeV5LocalKey } from "@webpqc/paseto";
 *
 * // "k5.local...."
 * const key = encodeV5LocalKey(crypto.getRandomValues(new Uint8Array(32)));
 * const encryptor = await createV5Encryptor(key);
 * encryptor.destroy();
 * ```
 */
export function encodeV5LocalKey(key: Uint8Array): string {
  return paserkOf("v5", "local", 32, key, "key");
}

/**
 * Gives the private key of "v5.public" for the seed of ML-DSA-87: the PASERK
 * of the type "secret" of Version 5, which is "k5.secret." and the seed in
 * base64url, and which {@link createV5Signer} takes.
 *
 * The seed is the private key which `generateMlDsa87KeyPair` of
 * `@webpqc/mldsa` gives, and not the private key of FIPS 204 which is
 * expanded from it. The PASERK is as secret as the seed, and a string cannot
 * be erased as the seed can.
 *
 * @param seed The seed of ML-DSA-87 (32 octets).
 * @returns The PASERK: "k5.secret." and 43 characters.
 * @throws {PasetoError} if the seed is not a Uint8Array of 32 octets.
 *
 * @example
 *
 * ```ts
 * import { encodeV5PublicKey, encodeV5SecretKey } from "@webpqc/paseto";
 * import {
 *   generateMlDsa87KeyPair,
 *   mlDsa87KeyGen,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa87KeyPair({ fallback: mlDsa87KeyGen });
 * const secretKey = encodeV5SecretKey(sk); // "k5.secret...."
 * const publicKey = encodeV5PublicKey(pk); // "k5.public...."
 * ```
 */
export function encodeV5SecretKey(seed: Uint8Array): string {
  return paserkOf("v5", "secret", 32, seed, "seed");
}

/**
 * Gives the public key of "v5.public" for the public key of ML-DSA-87: the
 * PASERK of the type "public" of Version 5, which is "k5.public." and the
 * public key in base64url, and which {@link createV5Verifier} takes.
 *
 * @param pk The public key of ML-DSA-87 (2592 octets).
 * @returns The PASERK: "k5.public." and 3,456 characters.
 * @throws {PasetoError} if the public key is not a Uint8Array of 2592
 *   octets.
 *
 * @example
 *
 * ```ts
 * import { createV5Verifier, encodeV5PublicKey } from "@webpqc/paseto";
 * import {
 *   createMlDsa87Verifier,
 *   mlDsa87Verify,
 * } from "@webpqc/mldsa";
 *
 * async function verifierOf(pk: Uint8Array) {
 *   // "k5.public...."
 *   const key = encodeV5PublicKey(pk);
 *   return await createV5Verifier(key, createMlDsa87Verifier);
 * }
 * ```
 */
export function encodeV5PublicKey(pk: Uint8Array): string {
  return paserkOf("v5", "public", 2592, pk, "pk");
}
