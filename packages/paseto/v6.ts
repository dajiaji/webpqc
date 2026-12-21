/**
 * PASETO Version 6, which is the one of the algorithms of libsodium with a
 * post-quantum signature:
 *
 * - "v6.local": tokens which are encrypted with XChaCha20 and authenticated
 *   with BLAKE2b, as the ones of "v4.local".
 * - "v6.public": tokens which are signed with ML-DSA-44 (FIPS 204).
 *
 * A key is a PASERK of the type "local", "secret" or "public" of Version 6,
 * which tells what it is for: "k6.local.", "k6.secret." or "k6.public."
 * and the octets of the key in base64url.
 *
 * @example
 *
 * ```ts
 * import {
 *   createV6Signer,
 *   createV6Verifier,
 *   encodeV6PublicKey,
 *   encodeV6SecretKey,
 * } from "@webpqc/paseto/v6";
 * import {
 *   createMlDsa44Signer,
 *   createMlDsa44Verifier,
 *   deriveMlDsa44KeyPair,
 *   generateMlDsa44KeyPair,
 *   mlDsa44KeyGen,
 *   mlDsa44Sign,
 *   mlDsa44Verify,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa44KeyPair({ fallback: mlDsa44KeyGen });
 *
 * const signer = await createV6Signer(
 *   encodeV6SecretKey(sk), // "k6.secret...."
 *   (seed) => deriveMlDsa44KeyPair(seed, { fallback: mlDsa44KeyGen }),
 *   (sk) => createMlDsa44Signer(sk, { fallback: mlDsa44Sign }),
 * );
 * const token = await signer.sign(new TextEncoder().encode("hello"));
 * signer.destroy();
 *
 * const verifier = await createV6Verifier(
 *   encodeV6PublicKey(pk), // "k6.public...."
 *   (pk) => createMlDsa44Verifier(pk, { fallback: mlDsa44Verify }),
 * );
 * const { payload } = await verifier.verify(token);
 * ```
 *
 * @module
 */

export { PasetoError } from "./src/errors.ts";
export type {
  CreateMlDsaSigner,
  CreateMlDsaVerifier,
  DeriveMlDsaKeyPair,
  MlDsaSigner,
  MlDsaVerifier,
  PasetoDecryptOptions,
  PasetoDecryptor,
  PasetoDecryptResult,
  PasetoEncryptOptions,
  PasetoEncryptor,
  PasetoSigner,
  PasetoSignOptions,
  PasetoVerifier,
  PasetoVerifyOptions,
  PasetoVerifyResult,
} from "./src/types.ts";
export type { PasetoFooterOptions } from "./src/token/footer.ts";
export { decodeFooter } from "./src/token/footer.ts";
export { createV6Encryptor } from "./src/v6/encryptor.ts";
export { createV6Decryptor } from "./src/v6/decryptor.ts";
export { createV6Signer } from "./src/v6/signer.ts";
export { createV6Verifier } from "./src/v6/verifier.ts";
export {
  encodeV6LocalKey,
  encodeV6PublicKey,
  encodeV6SecretKey,
} from "./src/v6/paserk.ts";
