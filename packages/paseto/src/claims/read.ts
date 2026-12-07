// See the comment at the top of ./write.ts.

import { PasetoError } from "../errors.ts";
import { objectOf } from "../json/parse.ts";
import { ownOf } from "../own.ts";
import { stringsOf } from "../strings.ts";
import { checkClaims, dateOf, nonExpiringOf, nowOf } from "./check.ts";
import type { PasetoClaims } from "./types.ts";

/** What the claims of a token have to be, as the options tell. */
export interface ClaimChecks {
  /** The current time, in seconds since 1970-01-01T00:00:00Z. */
  now: number;
  /** How many seconds the clocks may differ by. */
  tolerance: number;
  /** Whether a token which has no "exp" is accepted. */
  nonExpiring: boolean;
  /** The names of the claims which the token has to have. */
  required: string[];
  /** The registered claims which have to be a value, and the value. */
  expected: [name: string, value: string | undefined][];
}

/**
 * Reads an option which is a string.
 *
 * @throws {PasetoError} if it is given and is not a string.
 */
function stringOf(opts: object | undefined, name: string): string | undefined {
  const value = opts === undefined ? undefined : ownOf(opts, name);
  if (value !== undefined && typeof value !== "string") {
    throw new PasetoError(`${name} must be a string`);
  }
  return value as string | undefined;
}

/**
 * Reads the options of {@link decryptClaims} and of {@link verifyClaims}
 * which are about the claims, before the token is read: they are the own
 * ones alone, and are read once.
 *
 * @param opts The options, which are an object if they are given.
 * @throws {PasetoError} if one is not valid.
 */
export function checksOf(opts: object | undefined): ClaimChecks {
  const tolerance = opts === undefined
    ? undefined
    : ownOf(opts, "clockTolerance");
  if (
    tolerance !== undefined &&
    !(Number.isFinite(tolerance) && tolerance as number >= 0)
  ) {
    throw new PasetoError(
      "clockTolerance must be a non-negative number of seconds",
    );
  }
  const names = opts === undefined ? undefined : ownOf(opts, "requiredClaims");
  const required = names === undefined ? [] : stringsOf(names);
  if (required === undefined) {
    throw new PasetoError("requiredClaims must be an array of strings");
  }
  return {
    // Of the time when the options are given: what the token is checked
    // against does not depend on how long it takes to authenticate it.
    now: nowOf(opts),
    tolerance: (tolerance as number | undefined) ?? 0,
    nonExpiring: nonExpiringOf(opts),
    required,
    expected: [
      ["iss", stringOf(opts, "issuer")],
      ["sub", stringOf(opts, "subject")],
      ["aud", stringOf(opts, "audience")],
      ["jti", stringOf(opts, "tokenId")],
    ],
  };
}

/**
 * Reads the claims of a token which is authentic, and checks them.
 *
 * @param payload The payload of the token.
 * @param checks What the claims have to be.
 * @returns The claims.
 * @throws {PasetoError} if the payload is not a JSON object in UTF-8, if it
 *   has a member named "__proto__", a lone surrogate, or two members of one
 *   name, at any depth, or if a claim is not valid.
 */
export function claimsOf(
  payload: Uint8Array,
  checks: ClaimChecks,
): PasetoClaims {
  const claims = objectOf(
    payload,
    "claims",
    "the payload must be a JSON object",
  );
  checkClaims(claims);
  const { now, tolerance } = checks;
  const exp = dateOf(claims, "exp");
  // A token which does not tell when it expires is rejected, unless the
  // application accepts one which never does.
  if (exp === undefined && !checks.nonExpiring) {
    throw new PasetoError('"exp" must be present');
  }
  for (const name of checks.required) {
    if (ownOf(claims, name) === undefined) {
      throw new PasetoError(`"${name}" must be present`);
    }
  }
  // The current time has to be less than or equal to it (Validators of the
  // specification).
  if (exp !== undefined && now - tolerance > exp) {
    throw new PasetoError('the token has expired ("exp")');
  }
  const nbf = dateOf(claims, "nbf");
  if (nbf !== undefined && now + tolerance < nbf) {
    throw new PasetoError('the token is not valid yet ("nbf")');
  }
  const iat = dateOf(claims, "iat");
  if (iat !== undefined && now + tolerance < iat) {
    throw new PasetoError('"iat" must not be in the future');
  }
  for (const [name, value] of checks.expected) {
    if (value !== undefined && ownOf(claims, name) !== value) {
      throw new PasetoError(`"${name}" must be "${value}"`);
    }
  }
  return claims as PasetoClaims;
}
