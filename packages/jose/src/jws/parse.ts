// What reads a JWS and what writes one are separate modules, as the ones for
// JWK are: an application which only verifies does not bundle what signs.

import { decodePublicBase64Url } from "../base64url/decode.ts";
import { JoseError } from "../errors.ts";
import { objectOf } from "../json/parse.ts";
import { ownOf } from "../own.ts";

/**
 * The default of {@link JwsDecodeOptions.maxLength}: 1 MiB of characters.
 *
 * A JWS of the largest signature of this package's algorithms, of
 * SLH-DSA-SHAKE-256f (49,856 octets, 66,475 characters), still has room for a
 * payload of more than 700 KiB.
 */
export const DEFAULT_MAX_LENGTH = 1048576;

/**
 * The default of {@link JwsDecodeOptions.maxHeaderLength}: 64 KiB of
 * characters, enough for a header with a public key of ML-DSA-87 as "jwk", or
 * with a chain of a few certificates of ML-DSA as "x5c".
 */
export const DEFAULT_MAX_HEADER_LENGTH = 65536;

/**
 * Reads a limit of the options of {@link decodeJwsHeader} or of
 * {@link verifyJws}: a non-negative integer, or Infinity for none.
 *
 * Only an option which the object has itself is read, so a polluted
 * Object.prototype does not lift a limit.
 *
 * @throws {JoseError} if the options are not an object, or the limit is not
 *   such a number.
 */
export function limitOf(opts: unknown, name: string, fallback: number): number {
  if (opts === undefined) {
    return fallback;
  }
  if (typeof opts !== "object" || opts === null) {
    throw new JoseError("opts must be an object");
  }
  const value = ownOf(opts, name);
  if (value === undefined) {
    return fallback;
  }
  if (
    typeof value !== "number" ||
    !(Number.isSafeInteger(value) && value >= 0 || value === Infinity)
  ) {
    throw new JoseError(`${name} must be a non-negative integer or Infinity`);
  }
  return value;
}

/**
 * Splits a JWS in the JWS Compact Serialization (RFC 7515, Section 7.1) into
 * its three parts, which are the header, the payload and the signature, each
 * still encoded.
 *
 * @param jws The JWS, which may be anything.
 * @param maxLength The most characters which it may have.
 * @throws {JoseError} if it is not a string of three parts, or if it is
 *   longer than `maxLength`.
 */
export function partsOf(jws: unknown, maxLength: number): string[] {
  if (typeof jws === "string" && jws.length > maxLength) {
    // Before it is split, so that nothing is made out of it.
    throw new JoseError(`jws must be at most ${maxLength} characters`);
  }
  // No more than four parts are made out of it, however many it has.
  const parts = typeof jws === "string" ? jws.split(".", 4) : [];
  if (parts.length !== 3) {
    throw new JoseError("jws must be a string of three parts");
  }
  return parts;
}

/**
 * Decodes the JWS Protected Header: the first part of a JWS.
 *
 * @param encoded The header as it is in the JWS.
 * @param maxLength The most characters which it may have, encoded.
 * @returns The header, of which no parameter is checked.
 * @throws {JoseError} if it is longer than `maxLength`, if it is not the
 *   base64url encoding of a JSON object in UTF-8, or if it has a member named
 *   "__proto__", a lone surrogate, or two members of one name, at any depth.
 */
export function headerOf(
  encoded: string,
  maxLength: number,
): Record<string, unknown> {
  if (encoded.length > maxLength) {
    // Before it is decoded.
    throw new JoseError(`the header must be at most ${maxLength} characters`);
  }
  // What is not base64url is decoded to nothing, which is not JSON either.
  return objectOf(
    decodePublicBase64Url(encoded),
    "header",
    "the header must be a JSON object in base64url",
  );
}
