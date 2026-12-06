// This module has nothing but function declarations, as ../bytes.ts.

import { JoseError } from "../errors.ts";
import { ownOf } from "../own.ts";
import { stringsOf } from "../strings.ts";

/**
 * Reads a claim which is a NumericDate (RFC 7519, Section 2): "exp", "nbf"
 * or "iat".
 *
 * @returns The claim, or undefined if the claims do not have it.
 * @throws {JoseError} if it is not a finite number. JSON has no other, but
 *   `JSON.parse` gives Infinity for a number which is too large, e.g. 1e999.
 */
export function dateOf(
  claims: Record<string, unknown>,
  name: string,
): number | undefined {
  const value = ownOf(claims, name);
  if (value !== undefined && !Number.isFinite(value)) {
    throw new JoseError(`"${name}" must be a number`);
  }
  return value as number | undefined;
}

/**
 * Reads "aud" (RFC 7519, Section 4.1.3).
 *
 * @returns The audiences, or undefined if the claims do not have "aud".
 * @throws {JoseError} if it is neither a string nor an array of strings.
 */
export function audiencesOf(
  claims: Record<string, unknown>,
): string[] | undefined {
  const aud = ownOf(claims, "aud");
  if (aud === undefined) {
    return undefined;
  }
  const audiences = typeof aud === "string" ? [aud] : stringsOf(aud);
  if (audiences === undefined) {
    throw new JoseError('"aud" must be a string or an array of strings');
  }
  return audiences;
}

/**
 * Checks that the registered claims (RFC 7519, Section 4.1) are of their
 * types where the claims have them. What signs checks so the claims which it
 * writes, as what verifies does the ones which it reads, so that no JWT is
 * made which is rejected for them.
 *
 * @throws {JoseError} if one is not of its type.
 */
export function checkClaims(claims: Record<string, unknown>): void {
  for (const name of ["exp", "nbf", "iat"]) {
    dateOf(claims, name);
  }
  for (const name of ["iss", "sub", "jti"]) {
    const value = ownOf(claims, name);
    if (value !== undefined && typeof value !== "string") {
      throw new JoseError(`"${name}" must be a string`);
    }
  }
  audiencesOf(claims);
}
