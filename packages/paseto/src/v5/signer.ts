import { signerOf } from "../public/signer.ts";
import type {
  CreateMlDsaSigner,
  DeriveMlDsaKeyPair,
  PasetoSigner,
} from "../types.ts";

/**
 * Creates a signer of "v5.public", which holds a private key of ML-DSA-87: it
 * makes tokens which are signed with ML-DSA-87, together with the public key
 * of the private key.
 *
 * The key is a PASERK of the type "secret" of Version 5: "k5.secret." and,
 * in base64url, the seed of 32 octets which is the private key, as
 * `generateMlDsa87KeyPair` of `@webpqc/mldsa` gives it.
 * {@link encodeV5SecretKey} gives the PASERK for the seed. It tells what it
 * is for, so that the key of another version or of another purpose is not
 * taken for one of "v5.public".
 *
 * The package has no ML-DSA of its own: give the functions of ML-DSA-87 which
 * derive the key pair of a seed and which create a signer, e.g. the ones of
 * `@webpqc/mldsa`. Functions of another parameter set are rejected. Call
 * `destroy()` of the signer to erase the private key which it holds, when it
 * is no longer needed.
 *
 * The tokens are signed with the empty context string, and as the signer of
 * ML-DSA signs: the hedged variant of FIPS 204 by default for the one of
 * `@webpqc/mldsa`.
 *
 * @param key A private key of "v5.public": the PASERK, which begins with
 *   "k5.secret.".
 * @param deriveKeyPair The function which derives a key pair of ML-DSA-87
 *   from a seed: `deriveMlDsa87KeyPair` of `@webpqc/mldsa`.
 * @param createSigner The function which creates a signer of ML-DSA-87 for a
 *   private key: `createMlDsa87Signer` of `@webpqc/mldsa`.
 * @returns A promise that resolves to a {@link PasetoSigner} instance.
 * @throws {PasetoError} if the key is not a PASERK which is "k5.secret." and
 *   32 octets in base64url, or if the functions are not the ones of
 *   ML-DSA-87. What the functions throw is thrown as it is.
 *
 * @example
 *
 * ```ts
 * import { createV5Signer, encodeV5SecretKey } from "@webpqc/paseto";
 * import {
 *   createMlDsa87Signer,
 *   deriveMlDsa87KeyPair,
 *   generateMlDsa87KeyPair,
 *   mlDsa87KeyGen,
 *   mlDsa87Sign,
 * } from "@webpqc/mldsa";
 *
 * const [_pk, sk] = await generateMlDsa87KeyPair({ fallback: mlDsa87KeyGen });
 * const signer = await createV5Signer(
 *   encodeV5SecretKey(sk), // "k5.secret...."
 *   (seed) => deriveMlDsa87KeyPair(seed, { fallback: mlDsa87KeyGen }),
 *   (sk) => createMlDsa87Signer(sk, { fallback: mlDsa87Sign }),
 * );
 * const token = await signer.sign(new TextEncoder().encode("hello"));
 * signer.destroy();
 * ```
 */
export function createV5Signer(
  key: string,
  deriveKeyPair: DeriveMlDsaKeyPair,
  createSigner: CreateMlDsaSigner,
): Promise<PasetoSigner> {
  return signerOf(
    "v5",
    "ML-DSA-87",
    2592,
    4627,
    key,
    deriveKeyPair,
    createSigner,
  );
}
