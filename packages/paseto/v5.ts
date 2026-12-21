/**
 * PASETO Version 5, which is the one of the algorithms of NIST with a
 * post-quantum signature:
 *
 * - "v5.local": tokens which are encrypted with AES-256-CTR and
 *   authenticated with HMAC-SHA384, as the ones of "v3.local".
 * - "v5.public": tokens which are signed with ML-DSA-87 (FIPS 204).
 *
 * A key is a PASERK of the type "local", "secret" or "public" of Version 5,
 * which tells what it is for: "k5.local.", "k5.secret." or "k5.public."
 * and the octets of the key in base64url.
 *
 * @example
 *
 * ```ts
 * import {
 *   createV5Signer,
 *   createV5Verifier,
 *   encodeV5PublicKey,
 *   encodeV5SecretKey,
 * } from "@webpqc/paseto/v5";
 * import {
 *   createMlDsa87Signer,
 *   createMlDsa87Verifier,
 *   deriveMlDsa87KeyPair,
 *   generateMlDsa87KeyPair,
 *   mlDsa87KeyGen,
 *   mlDsa87Sign,
 *   mlDsa87Verify,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa87KeyPair({ fallback: mlDsa87KeyGen });
 *
 * const signer = await createV5Signer(
 *   encodeV5SecretKey(sk), // "k5.secret...."
 *   (seed) => deriveMlDsa87KeyPair(seed, { fallback: mlDsa87KeyGen }),
 *   (sk) => createMlDsa87Signer(sk, { fallback: mlDsa87Sign }),
 * );
 * const token = await signer.sign(new TextEncoder().encode("hello"));
 * signer.destroy();
 *
 * const verifier = await createV5Verifier(
 *   encodeV5PublicKey(pk), // "k5.public...."
 *   (pk) => createMlDsa87Verifier(pk, { fallback: mlDsa87Verify }),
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
export { createV5Encryptor } from "./src/v5/encryptor.ts";
export { createV5Decryptor } from "./src/v5/decryptor.ts";
export { createV5Signer } from "./src/v5/signer.ts";
export { createV5Verifier } from "./src/v5/verifier.ts";
export {
  encodeV5LocalKey,
  encodeV5PublicKey,
  encodeV5SecretKey,
} from "./src/v5/paserk.ts";
