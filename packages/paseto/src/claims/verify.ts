import { optionsOf } from "../options.ts";
import type { PasetoVerifier } from "../types.ts";
import { checksOf, claimsOf } from "./read.ts";
import type {
  PasetoClaimsVerifyOptions,
  PasetoClaimsVerifyResult,
} from "./types.ts";

/**
 * Verifies a token, and gives its claims and its footer: `verify` of the
 * verifier, of which the payload has to be a JSON object in UTF-8, the
 * claims. One which has, at any depth, a member named "__proto__", a lone
 * surrogate, or two members of one name, is rejected. The claims are looked
 * at only once the signature is verified.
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
 * @param verifier What verifies the signature with the public key: see
 *   {@link PasetoVerifier}.
 * @param token The token.
 * @param opts Options: see {@link PasetoClaimsVerifyOptions}.
 * @returns A promise that resolves to the claims and the footer of the
 *   token.
 * @throws {PasetoError} for what `verify` of the verifier throws for, if an
 *   option is not valid, if the payload is not a JSON object, or if a claim
 *   is not valid.
 *
 * @example
 *
 * ```ts
 * import { createV6Verifier, verifyClaims } from "@webpqc/paseto";
 * import {
 *   createMlDsa44Verifier,
 *   mlDsa44Verify,
 * } from "@webpqc/mldsa";
 *
 * // The key: "k6.public...."
 * async function verify(key: string, token: string) {
 *   const verifier = await createV6Verifier(key, createMlDsa44Verifier);
 *   const { claims } = await verifyClaims(verifier, token, {
 *     issuer: "https://issuer.example",
 *     clockTolerance: 30,
 *   });
 *   return claims.sub;
 * }
 * ```
 */
export async function verifyClaims(
  verifier: PasetoVerifier,
  token: string,
  opts?: PasetoClaimsVerifyOptions,
): Promise<PasetoClaimsVerifyResult> {
  // The options are checked before the token is read, as the verifier does
  // the ones of the token.
  const checks = checksOf(optionsOf(opts));
  const { payload, footer } = await verifier.verify(token, opts);
  return { claims: claimsOf(payload, checks), footer };
}
