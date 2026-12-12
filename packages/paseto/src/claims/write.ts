// What writes the claims and what reads them are separate modules, as the
// ones for a token are.

import { PasetoError } from "../errors.ts";
import { parseMembers } from "../json/member.ts";
import { stringifyObject } from "../json/stringify.ts";
import { ownOf } from "../own.ts";
import { checkClaims, nonExpiringOf, nowOf } from "./check.ts";
import type { PasetoClaims } from "./types.ts";

/** The default of the option `expiresIn`: 1 hour, in seconds. */
const DEFAULT_EXPIRES_IN = 3600;

/** 9999-12-31T23:59:59Z: the last second which a DateTime can tell. */
const MAX_SECONDS = 253402300799;

/**
 * Writes the claims of a token as its payload: a JSON object in UTF-8.
 *
 * Claims which have no "exp" are given the one of the option `expiresIn`
 * from now, unless the option `nonExpiring` is true.
 *
 * @param claims The claims, which may be anything.
 * @param opts The options, which are an object if they are given.
 * @returns The payload.
 * @throws {PasetoError} if the claims are not an object which JSON can
 *   represent, have a registered claim which is not of its type, or have
 *   "toJSON", "__proto__" or a lone surrogate, if they have an "exp" which
 *   is written as nothing, e.g. a function, unless the option `nonExpiring`
 *   is true, or if an option is not valid.
 */
export function payloadOf(
  claims: PasetoClaims,
  opts: object | undefined,
): Uint8Array {
  if (typeof claims !== "object" || claims === null || Array.isArray(claims)) {
    throw new PasetoError("claims must be an object");
  }
  const nonExpiring = nonExpiringOf(opts);
  const lifetime = opts === undefined ? undefined : ownOf(opts, "expiresIn");
  if (
    lifetime !== undefined &&
    !(Number.isFinite(lifetime) && lifetime as number > 0)
  ) {
    throw new PasetoError("expiresIn must be a positive number of seconds");
  }
  const expiresIn = lifetime as number | undefined;
  // A token either expires or does not.
  if (nonExpiring && expiresIn !== undefined) {
    throw new PasetoError("expiresIn must not be given with nonExpiring");
  }
  const now = nowOf(opts);
  // Without a prototype: what is checked and what is written are the own
  // claims alone, which are read once.
  const object: Record<string, unknown> = { __proto__: null, ...claims };
  if (object.exp === undefined && !nonExpiring) {
    // A whole second, as fractions are better left out of what is written.
    const exp = Math.floor(now + (expiresIn ?? DEFAULT_EXPIRES_IN));
    if (exp > MAX_SECONDS) {
      throw new PasetoError("expiresIn must be within the year 9999");
    }
    object.exp = `${new Date(exp * 1000).toISOString().slice(0, 19)}Z`;
  }
  const json = stringifyObject(object, "claims");
  // What is written is checked, as what reads the token checks it: not the
  // claims before they are written, as a value such as a Date is written as
  // another, and a "toJSON" of one claim may change another.
  // The "exp" has to be there, unless the token may never expire: one which
  // is written as nothing, e.g. a function, is given no default above, and
  // is no "exp" of the token, which would never expire.
  checkClaims(
    parseMembers(json, "claims") as Record<string, unknown>,
    !nonExpiring,
  );
  return new TextEncoder().encode(json);
}
