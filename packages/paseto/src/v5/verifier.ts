import { verifierOf } from "../public/verifier.ts";
import type { CreateMlDsaVerifier, PasetoVerifier } from "../types.ts";

/**
 * Creates a verifier of "v5.public", which holds a public key of ML-DSA-87:
 * it reads the tokens which a {@link PasetoSigner} of
 * {@link createV5Signer} makes with the private key of the public key, and
 * no others.
 *
 * The key is a PASERK of the type "public" of Version 5: "k5.public." and
 * the 2592 octets of the public key in base64url, which
 * {@link encodeV5PublicKey} gives for the public key. The key of another
 * version or of another purpose is rejected.
 *
 * The package has no ML-DSA of its own: give the function of ML-DSA-87 which
 * creates a verifier, e.g. the one of `@webpqc/mldsa`. A function of another
 * parameter set is rejected.
 *
 * @param key A public key of "v5.public": the PASERK, which begins with
 *   "k5.public.".
 * @param createVerifier The function which creates a verifier of ML-DSA-87
 *   for a public key: `createMlDsa87Verifier` of `@webpqc/mldsa`.
 * @returns A promise that resolves to a {@link PasetoVerifier} instance.
 * @throws {PasetoError} if the key is not a PASERK which is "k5.public." and
 *   2592 octets in base64url, or if the function is not the one of
 *   ML-DSA-87. What the function throws is thrown as it is.
 *
 * @example
 *
 * ```ts
 * import { createV5Verifier } from "@webpqc/paseto";
 * import {
 *   createMlDsa87Verifier,
 *   mlDsa87Verify,
 * } from "@webpqc/mldsa";
 *
 * // The key: "k5.public...."
 * async function verify(key: string, token: string) {
 *   const verifier = await createV5Verifier(key, createMlDsa87Verifier);
 *   const { payload, footer } = await verifier.verify(token);
 *   return { payload, footer };
 * }
 * ```
 */
export function createV5Verifier(
  key: string,
  createVerifier: CreateMlDsaVerifier,
): Promise<PasetoVerifier> {
  return verifierOf("v5", "ML-DSA-87", 2592, 4627, key, createVerifier);
}
