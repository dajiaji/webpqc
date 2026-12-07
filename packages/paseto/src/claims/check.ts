// This module has nothing but function declarations, as ../bytes.ts.

import { PasetoError } from "../errors.ts";
import { ownOf } from "../own.ts";
import { secondsOf } from "./datetime.ts";

/**
 * Reads a claim which is a DateTime: "exp", "nbf" or "iat".
 *
 * @returns The seconds since 1970-01-01T00:00:00Z, or undefined if the
 *   claims do not have it.
 * @throws {PasetoError} if it is not a DateTime.
 */
export function dateOf(
  claims: Record<string, unknown>,
  name: string,
): number | undefined {
  const value = ownOf(claims, name);
  if (value === undefined) {
    return undefined;
  }
  const seconds = secondsOf(value);
  if (seconds === undefined) {
    throw new PasetoError(
      `"${name}" must be a DateTime, e.g. "2039-01-01T00:00:00Z"`,
    );
  }
  return seconds;
}

/**
 * Checks that the registered claims (Registered Claims of the
 * specification) are of their types where the claims have them. What makes a
 * token checks so the claims which it writes, as what reads one does the
 * ones which it reads, so that no token is made which is rejected for them.
 *
 * @throws {PasetoError} if one is not of its type.
 */
export function checkClaims(claims: Record<string, unknown>): void {
  for (const name of ["exp", "nbf", "iat"]) {
    dateOf(claims, name);
  }
  for (const name of ["iss", "sub", "aud", "jti"]) {
    const value = ownOf(claims, name);
    if (value !== undefined && typeof value !== "string") {
      throw new PasetoError(`"${name}" must be a string`);
    }
  }
}

/**
 * Reads the option `now`: the current time as a DateTime.
 *
 * @returns The seconds since 1970-01-01T00:00:00Z: the ones of the option,
 *   or the ones of the runtime if it is not given.
 * @throws {PasetoError} if it is not a DateTime.
 */
export function nowOf(opts: object | undefined): number {
  const value = opts === undefined ? undefined : ownOf(opts, "now");
  if (value === undefined) {
    return Date.now() / 1000;
  }
  const seconds = secondsOf(value);
  if (seconds === undefined) {
    throw new PasetoError(
      'now must be a DateTime, e.g. "2039-01-01T00:00:00Z"',
    );
  }
  return seconds;
}

/**
 * Reads the option `nonExpiring`.
 *
 * @throws {PasetoError} if it is given and is not a boolean.
 */
export function nonExpiringOf(opts: object | undefined): boolean {
  const value = opts === undefined ? undefined : ownOf(opts, "nonExpiring");
  if (value !== undefined && typeof value !== "boolean") {
    throw new PasetoError("nonExpiring must be a boolean");
  }
  return value === true;
}
