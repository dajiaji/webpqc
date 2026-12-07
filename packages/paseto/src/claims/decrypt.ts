import { optionsOf } from "../options.ts";
import type { PasetoDecryptor } from "../types.ts";
import { checksOf, claimsOf } from "./read.ts";
import type {
  PasetoClaimsDecryptOptions,
  PasetoClaimsDecryptResult,
} from "./types.ts";

/**
 * Decrypts a token, and gives its claims and its footer: `decrypt` of the
 * decryptor, of which the payload has to be a JSON object in UTF-8, the
 * claims. One which has, at any depth, a member named "__proto__", a lone
 * surrogate, or two members of one name, is rejected. The claims are looked
 * at only once the token is authenticated.
 *
 * The registered claims are checked where the token has them:
 *
 * - each has to be of its type: see {@link PasetoClaims};
 * - "exp" has to be there, unless the option `nonExpiring` is true, and not
 *   before the current time;
 * - "nbf" and "iat" have to be not after the current time: a token is not
 *   issued in the future. Each of the three is allowed the option
 *   `clockTolerance`;
 * - "iss", "sub", "aud" and "jti" have to be the options `issuer`,
 *   `subject`, `audience` and `tokenId`, if they are given.
 *
 * @param decryptor What decrypts with the symmetric key: see
 *   {@link PasetoDecryptor}.
 * @param token The token.
 * @param opts Options: see {@link PasetoClaimsDecryptOptions}.
 * @returns A promise that resolves to the claims and the footer of the
 *   token.
 * @throws {PasetoError} for what `decrypt` of the decryptor throws for, if
 *   an option is not valid, if the payload is not a JSON object, or if a
 *   claim is not valid.
 *
 * @example
 *
 * ```ts
 * import { createV6Decryptor, decryptClaims } from "@webpqc/paseto";
 *
 * // The key: "k6.local...."
 * async function decrypt(key: string, token: string) {
 *   const decryptor = await createV6Decryptor(key);
 *   const { claims } = await decryptClaims(decryptor, token, {
 *     audience: "https://app.example",
 *     clockTolerance: 30,
 *   });
 *   decryptor.destroy();
 *   return claims.sub;
 * }
 * ```
 */
export async function decryptClaims(
  decryptor: PasetoDecryptor,
  token: string,
  opts?: PasetoClaimsDecryptOptions,
): Promise<PasetoClaimsDecryptResult> {
  // The options are checked before the token is read, as the decryptor does
  // the ones of the token.
  const checks = checksOf(optionsOf(opts));
  const { payload, footer } = await decryptor.decrypt(token, opts);
  return { claims: claimsOf(payload, checks), footer };
}
