// See the comment at the top of ./write.ts.

import { decodeBase64Url } from "../base64url/decode.ts";
import { equalBytes } from "../equal.ts";
import { PasetoError } from "../errors.ts";
import { bytesOption, optionsOf } from "../options.ts";
import { ownOf } from "../own.ts";

/**
 * The default of the option `maxLength`: 1 MiB of characters.
 *
 * A token of "v5.public", whose signature is 4,627 octets (6,170
 * characters), still has room for a payload of more than 700 KiB.
 */
export const DEFAULT_MAX_LENGTH = 1048576;

/**
 * Reads the option `maxLength`: a non-negative integer, or Infinity for no
 * limit.
 *
 * Only an option which the object has itself is read, so a polluted
 * Object.prototype does not lift the limit.
 *
 * @throws {PasetoError} if it is not such a number.
 */
export function maxLengthOf(opts: object | undefined): number {
  const value = opts === undefined ? undefined : ownOf(opts, "maxLength");
  if (value === undefined) {
    return DEFAULT_MAX_LENGTH;
  }
  if (
    typeof value !== "number" ||
    !(Number.isSafeInteger(value) && value >= 0 || value === Infinity)
  ) {
    throw new PasetoError(
      "maxLength must be a non-negative integer or Infinity",
    );
  }
  return value;
}

/** The options of what reads a token, as they are used. */
export interface ReadOptions {
  /** What the footer has to be, or undefined for any. */
  expected: Uint8Array | undefined;
  /** The implicit assertion, which is empty for none. */
  implicit: Uint8Array;
  /** The most characters which the token may have. */
  maxLength: number;
}

/**
 * Reads the options of `decrypt` and of `verify`.
 *
 * @throws {PasetoError} if they are not an object, or if one is not valid.
 */
export function readOptionsOf(opts: unknown): ReadOptions {
  const o = optionsOf(opts);
  return {
    expected: bytesOption(o, "footer"),
    implicit: bytesOption(o, "implicitAssertion") ?? new Uint8Array(0),
    maxLength: maxLengthOf(o),
  };
}

/**
 * Splits a token into its parts, which are still encoded: the version, the
 * purpose, the body, and the footer if it has one.
 *
 * @param token The token, which may be anything.
 * @param maxLength The most characters which it may have.
 * @throws {PasetoError} if it is not a string of three or four parts of
 *   which none is empty, or if it is longer than `maxLength`.
 */
export function splitToken(token: unknown, maxLength: number): string[] {
  if (typeof token !== "string") {
    throw new PasetoError("token must be a string");
  }
  if (token.length > maxLength) {
    // Before it is split, so that nothing is made out of it.
    throw new PasetoError(`token must be at most ${maxLength} characters`);
  }
  // No more than five parts are made out of it, however many it has.
  const parts = token.split(".", 5);
  if (parts.length !== 3 && parts.length !== 4) {
    throw new PasetoError("token must have three or four parts");
  }
  // Neither the body nor a footer which is there is empty (Token Parsing
  // and Footer Handling): a token without a footer has no period for it.
  if (parts.includes("")) {
    throw new PasetoError("token must have no empty part");
  }
  return parts;
}

/** The parts of a token which follow its header, decoded. */
export interface TokenParts {
  /**
   * What follows the header: the nonce, the ciphertext and the tag, or the
   * payload and the signature.
   */
  body: Uint8Array;
  /** The footer as it is in the token, which is empty if it has none. */
  footer: Uint8Array;
}

/**
 * Reads a token of one version and one purpose (Token Parsing and Footer
 * Handling of the specification), without authenticating anything of it.
 *
 * @param token The token, which may be anything.
 * @param header The header which it has to have, with its trailing period:
 *   e.g. "v5.local.".
 * @param minSize The least octets which the body may be.
 * @param opts The options of what reads the token.
 * @throws {PasetoError} if it is not a token of the header, if it is longer
 *   than the limit, if its body or its footer is not in base64url, if its
 *   footer is not the one which is expected, or if its body is too short.
 */
export function partsOf(
  token: unknown,
  header: string,
  minSize: number,
  opts: ReadOptions,
): TokenParts {
  const parts = splitToken(token, opts.maxLength);
  // The version and the purpose are the ones of what reads the token,
  // whatever the token says.
  if (`${parts[0]}.${parts[1]}.` !== header) {
    throw new PasetoError(`token must begin with "${header}"`);
  }
  const body = decodeBase64Url(parts[2]);
  const footer = parts.length === 4
    ? decodeBase64Url(parts[3])
    : new Uint8Array(0);
  if (body === undefined || footer === undefined) {
    throw new PasetoError("token must be in base64url without padding");
  }
  // The footer which the application expects, in constant time. It is
  // authenticated as it is in the token in any case.
  if (opts.expected !== undefined && !equalBytes(opts.expected, footer)) {
    throw new PasetoError("the footer is not the one which is expected");
  }
  if (body.length < minSize) {
    throw new PasetoError("token is too short");
  }
  return { body, footer };
}
