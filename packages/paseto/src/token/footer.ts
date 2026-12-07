// See the comment at the top of ./write.ts.

import { decodeBase64Url } from "../base64url/decode.ts";
import { PasetoError } from "../errors.ts";
import { optionsOf } from "../options.ts";
import { maxLengthOf, splitToken } from "./read.ts";

/**
 * Options for {@link decodeFooter}: the limit of what is read of a
 * token, which comes from anywhere.
 */
export interface PasetoFooterOptions {
  /**
   * The most characters which the token may have: a longer one is rejected
   * before anything is made out of it. A non-negative integer, or `Infinity`
   * for no limit. Defaults to 1,048,576 (1 MiB).
   */
  maxLength?: number;
}

/**
 * Gives the footer of a token, of any version and any purpose, without
 * authenticating it: e.g. to choose the key by the ID which the footer has
 * (Key-ID Support of the specification), before the token is decrypted or
 * verified.
 *
 * Nothing of the footer is to be trusted until the token is authenticated
 * with it, which `decrypt` and `verify` do. A key must be looked up by the
 * ID among the keys of the application, and never be taken from the footer.
 *
 * @param token The token.
 * @param opts Options: see {@link PasetoFooterOptions}.
 * @returns The footer, which is empty if the token has none.
 * @throws {PasetoError} if an option is not valid, or if the token is not a
 *   string of three or four parts of which none is empty, is longer than
 *   the limit, or has a footer which is not in base64url without padding.
 *
 * @example
 *
 * ```ts
 * import { decodeFooter, type PasetoVerifier } from "@webpqc/paseto";
 *
 * async function verify(keys: Map<string, PasetoVerifier>, token: string) {
 *   const footer = new TextDecoder().decode(decodeFooter(token));
 *   const verifier = keys.get(footer);
 *   if (verifier === undefined) {
 *     throw new Error("unknown key");
 *   }
 *   return await verifier.verify(token);
 * }
 * ```
 */
export function decodeFooter(
  token: string,
  opts?: PasetoFooterOptions,
): Uint8Array {
  const parts = splitToken(token, maxLengthOf(optionsOf(opts)));
  const footer = parts.length === 4
    ? decodeBase64Url(parts[3])
    : new Uint8Array(0);
  if (footer === undefined) {
    throw new PasetoError("the footer must be in base64url without padding");
  }
  return footer;
}
