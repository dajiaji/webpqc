// This module has nothing but function declarations, as ./bytes.ts.

import { bytesOf } from "./bytes.ts";
import { PasetoError } from "./errors.ts";
import { ownOf } from "./own.ts";

/**
 * Checks the options of a function, which may be anything from a caller
 * without the types.
 *
 * @returns The options, or undefined if none is given.
 * @throws {PasetoError} if they are not an object.
 */
export function optionsOf(opts: unknown): object | undefined {
  if (opts !== undefined && (typeof opts !== "object" || opts === null)) {
    throw new PasetoError("opts must be an object");
  }
  return opts as object | undefined;
}

/**
 * Reads an option which is octets: `footer` or `implicitAssertion`.
 *
 * Only an option which the object has itself is read, and it is copied, so
 * that what is authenticated is what is written to the token.
 *
 * @returns A copy of the octets, or undefined if the option is not given.
 * @throws {PasetoError} if it is not a Uint8Array.
 */
export function bytesOption(
  opts: object | undefined,
  name: string,
): Uint8Array | undefined {
  const value = opts === undefined ? undefined : ownOf(opts, name);
  return value === undefined ? undefined : bytesOf(value, name);
}
