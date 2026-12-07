// What makes a token and what reads one are separate modules: an application
// which only reads tokens does not bundle what makes them.

import { encodeBase64Url } from "../base64url/encode.ts";
import { bytesOption, optionsOf } from "../options.ts";

/** The options of what makes a token, as they are used. */
export interface WriteOptions {
  /** The footer, which is empty for none. */
  footer: Uint8Array;
  /** The implicit assertion, which is empty for none. */
  implicit: Uint8Array;
}

/**
 * Reads the options of `encrypt` and of `sign`.
 *
 * @throws {PasetoError} if they are not an object, or if one is not valid.
 */
export function writeOptionsOf(opts: unknown): WriteOptions {
  const o = optionsOf(opts);
  return {
    footer: bytesOption(o, "footer") ?? new Uint8Array(0),
    implicit: bytesOption(o, "implicitAssertion") ?? new Uint8Array(0),
  };
}

/**
 * Writes a token: the header, the body in base64url, and the footer in
 * base64url if it is not empty.
 *
 * @param header The header, with its trailing period: e.g. "v5.local.".
 * @param body What follows the header: the nonce, the ciphertext and the
 *   tag, or the payload and the signature.
 * @param footer The footer.
 */
export function tokenOf(
  header: string,
  body: Uint8Array,
  footer: Uint8Array,
): string {
  const token = header + encodeBase64Url(body, body.length);
  return footer.length === 0
    ? token
    : `${token}.${encodeBase64Url(footer, footer.length)}`;
}
