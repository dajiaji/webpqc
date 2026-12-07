/**
 * The claims of a PASETO: tokens whose payload is a JSON object of claims,
 * which are made and read by what encrypts, decrypts, signs or verifies the
 * tokens of one version and one purpose, as `@webpqc/paseto/v5` and
 * `@webpqc/paseto/v6` create it.
 *
 * @example
 *
 * ```ts
 * import { decryptClaims, encryptClaims } from "@webpqc/paseto/claims";
 * import {
 *   createV6Decryptor,
 *   createV6Encryptor,
 *   encodeV6LocalKey,
 * } from "@webpqc/paseto/v6";
 *
 * const key = encodeV6LocalKey(crypto.getRandomValues(new Uint8Array(32)));
 *
 * const encryptor = await createV6Encryptor(key);
 * const token = await encryptClaims(encryptor, { sub: "alice" });
 * encryptor.destroy();
 *
 * const decryptor = await createV6Decryptor(key);
 * const { claims } = await decryptClaims(decryptor, token);
 * decryptor.destroy();
 * ```
 *
 * @module
 */

export { PasetoError } from "./src/errors.ts";
export type {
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
export type {
  PasetoClaims,
  PasetoClaimsDecryptOptions,
  PasetoClaimsDecryptResult,
  PasetoClaimsEncryptOptions,
  PasetoClaimsSignOptions,
  PasetoClaimsVerifyOptions,
  PasetoClaimsVerifyResult,
} from "./src/claims/types.ts";
export { encryptClaims } from "./src/claims/encrypt.ts";
export { decryptClaims } from "./src/claims/decrypt.ts";
export { signClaims } from "./src/claims/sign.ts";
export { verifyClaims } from "./src/claims/verify.ts";
