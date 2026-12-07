import { optionsOf } from "../options.ts";
import type { PasetoEncryptor } from "../types.ts";
import type { PasetoClaims, PasetoClaimsEncryptOptions } from "./types.ts";
import { payloadOf } from "./write.ts";

/**
 * Encrypts the claims of a token, and gives the token: `encrypt` of the
 * encryptor, of the claims as JSON.
 *
 * The registered claims have to be of their types, which
 * {@link decryptClaims} checks: see {@link PasetoClaims}. Claims which have
 * no "exp" are given one, of an hour from now, or of the option `expiresIn`:
 * a token which never expires is made only with the option `nonExpiring`. No
 * other claim is added.
 *
 * The claims may not have "toJSON", which `JSON.stringify` would call, to
 * write what it gives in place of them, nor, at any depth, a member named
 * "__proto__" or a lone surrogate, which {@link decryptClaims} rejects. Only
 * the claims which the object has itself are written: nothing of its
 * prototype.
 *
 * @param encryptor What encrypts with the symmetric key: see
 *   {@link PasetoEncryptor}.
 * @param claims The claims.
 * @param opts Options: see {@link PasetoClaimsEncryptOptions}.
 * @returns A promise that resolves to the token.
 * @throws {PasetoError} if the claims are not an object which JSON can
 *   represent, have a registered claim which is not of its type, or have
 *   "toJSON", "__proto__" or a lone surrogate, if an option is not valid, or
 *   for what `encrypt` of the encryptor throws for.
 *
 * @example
 *
 * ```ts
 * import {
 *   createV6Encryptor,
 *   encodeV6LocalKey,
 *   encryptClaims,
 * } from "@webpqc/paseto";
 *
 * const key = encodeV6LocalKey(crypto.getRandomValues(new Uint8Array(32)));
 * const encryptor = await createV6Encryptor(key);
 * const token = await encryptClaims(
 *   encryptor,
 *   { sub: "alice", aud: "https://app.example" },
 *   { expiresIn: 600 },
 * );
 * encryptor.destroy();
 * ```
 */
export async function encryptClaims(
  encryptor: PasetoEncryptor,
  claims: PasetoClaims,
  opts?: PasetoClaimsEncryptOptions,
): Promise<string> {
  // The options are read as the own ones alone, also by the encryptor.
  return await encryptor.encrypt(payloadOf(claims, optionsOf(opts)), opts);
}
