import { signerOf } from "../public/signer.ts";
import type {
  CreateMlDsaSigner,
  DeriveMlDsaKeyPair,
  PasetoSigner,
} from "../types.ts";

/**
 * Creates a signer of "v6.public", which holds a private key of ML-DSA-44: it
 * makes tokens which are signed with ML-DSA-44, together with the public key
 * of the private key.
 *
 * The key is a PASERK of the type "secret" of Version 6: "k6.secret." and,
 * in base64url, the seed of 32 octets which is the private key, as
 * `generateMlDsa44KeyPair` of `@webpqc/mldsa` gives it.
 * {@link encodeV6SecretKey} gives the PASERK for the seed. It tells what it
 * is for, so that the key of another version or of another purpose is not
 * taken for one of "v6.public".
 *
 * The package has no ML-DSA of its own: give the functions of ML-DSA-44 which
 * derive the key pair of a seed and which create a signer, e.g. the ones of
 * `@webpqc/mldsa`. Functions of another parameter set are rejected. Call
 * `destroy()` of the signer to erase the private key which it holds, when it
 * is no longer needed.
 *
 * The tokens are signed with the empty context string, and as the signer of
 * ML-DSA signs: the hedged variant of FIPS 204 by default for the one of
 * `@webpqc/mldsa`.
 *
 * @param key A private key of "v6.public": the PASERK, which begins with
 *   "k6.secret.".
 * @param deriveKeyPair The function which derives a key pair of ML-DSA-44
 *   from a seed: `deriveMlDsa44KeyPair` of `@webpqc/mldsa`.
 * @param createSigner The function which creates a signer of ML-DSA-44 for a
 *   private key: `createMlDsa44Signer` of `@webpqc/mldsa`.
 * @returns A promise that resolves to a {@link PasetoSigner} instance.
 * @throws {PasetoError} if the key is not a PASERK which is "k6.secret." and
 *   32 octets in base64url, or if the functions are not the ones of
 *   ML-DSA-44. What the functions throw is thrown as it is.
 *
 * @example
 *
 * ```ts
 * import { createV6Signer, encodeV6SecretKey } from "@webpqc/paseto";
 * import {
 *   createMlDsa44Signer,
 *   deriveMlDsa44KeyPair,
 *   generateMlDsa44KeyPair,
 *   mlDsa44KeyGen,
 *   mlDsa44Sign,
 * } from "@webpqc/mldsa";
 *
 * const [_pk, sk] = await generateMlDsa44KeyPair({ fallback: mlDsa44KeyGen });
 * const signer = await createV6Signer(
 *   encodeV6SecretKey(sk), // "k6.secret...."
 *   (seed) => deriveMlDsa44KeyPair(seed, { fallback: mlDsa44KeyGen }),
 *   (sk) => createMlDsa44Signer(sk, { fallback: mlDsa44Sign }),
 * );
 * const token = await signer.sign(new TextEncoder().encode("hello"));
 * signer.destroy();
 * ```
 */
export function createV6Signer(
  key: string,
  deriveKeyPair: DeriveMlDsaKeyPair,
  createSigner: CreateMlDsaSigner,
): Promise<PasetoSigner> {
  return signerOf(
    "v6",
    "ML-DSA-44",
    1312,
    2420,
    key,
    deriveKeyPair,
    createSigner,
  );
}
