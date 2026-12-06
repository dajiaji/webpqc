// This module has nothing but function declarations, as ../bytes.ts.

import { JoseError } from "../errors.ts";
import { parseMembers } from "./member.ts";

/**
 * Writes a JWS header or the claims of a JWT as a JSON text, which
 * {@link parseMembers} takes as the side which verifies does.
 *
 * @param object What to write: an object without a prototype, whose own
 *   members are already copied from what the application gives, so that
 *   nothing of `Object.prototype` is read for it.
 * @param name What it is, for the messages, e.g. "header".
 * @returns The JSON text. It is what the side which verifies reads, which
 *   may differ from what the caller has checked before: a value which the
 *   object shares with the application, e.g. an array, may be changed while
 *   it is written, by a "toJSON" of another value.
 * @throws {JoseError} if the object has "toJSON", or is not what JSON can
 *   represent, or if what is written has a member named "__proto__" or a
 *   lone surrogate, at any depth.
 */
export function stringifyObject(
  object: Record<string, unknown>,
  name: string,
): string {
  let json: string | undefined;
  try {
    // Not an object which has "toJSON": JSON.stringify would write what it
    // gives in place of the object which the caller has checked.
    if (object.toJSON === undefined) {
      json = JSON.stringify(object);
    }
  } catch {
    // e.g. a bigint, or an object which refers to itself.
  }
  if (json === undefined) {
    throw new JoseError(`${name} must be what JSON can represent`);
  }
  // What is written is checked, as what verifies checks it: "__proto__" and
  // a lone surrogate are rejected at any depth. Not what is given to a
  // replacer, which may be e.g. a String object, which JSON.stringify writes
  // as the string which it has only after the replacer. An object has no two
  // members of one name.
  parseMembers(json, name);
  return json;
}
