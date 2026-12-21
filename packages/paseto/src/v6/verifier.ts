import { verifierOf } from "../public/verifier.ts";
import type { CreateMlDsaVerifier, PasetoVerifier } from "../types.ts";

/**
 * Creates a verifier of "v6.public", which holds a public key of ML-DSA-44:
 * it reads the tokens which a {@link PasetoSigner} of
 * {@link createV6Signer} makes with the private key of the public key, and
 * no others.
 *
 * The key is a PASERK of the type "public" of Version 6: "k6.public." and
 * the 1312 octets of the public key in base64url, which
 * {@link encodeV6PublicKey} gives for the public key. The key of another
 * version or of another purpose is rejected.
 *
 * The package has no ML-DSA of its own: give the function of ML-DSA-44 which
 * creates a verifier, e.g. the one of `@webpqc/mldsa`. A function of another
 * parameter set is rejected.
 *
 * @param key A public key of "v6.public": the PASERK, which begins with
 *   "k6.public.".
 * @param createVerifier The function which creates a verifier of ML-DSA-44
 *   for a public key: `createMlDsa44Verifier` of `@webpqc/mldsa`.
 * @returns A promise that resolves to a {@link PasetoVerifier} instance.
 * @throws {PasetoError} if the key is not a PASERK which is "k6.public." and
 *   1312 octets in base64url, or if the function is not the one of
 *   ML-DSA-44. What the function throws is thrown as it is.
 *
 * @example
 *
 * ```ts
 * import { createV6Verifier } from "@webpqc/paseto";
 * import {
 *   createMlDsa44Verifier,
 *   mlDsa44Verify,
 * } from "@webpqc/mldsa";
 *
 * // The key: "k6.public...."
 * async function verify(key: string, token: string) {
 *   const verifier = await createV6Verifier(key, createMlDsa44Verifier);
 *   const { payload, footer } = await verifier.verify(token);
 *   return { payload, footer };
 * }
 * ```
 */
export function createV6Verifier(
  key: string,
  createVerifier: CreateMlDsaVerifier,
): Promise<PasetoVerifier> {
  return verifierOf("v6", "ML-DSA-44", 1312, 2420, key, createVerifier);
}
