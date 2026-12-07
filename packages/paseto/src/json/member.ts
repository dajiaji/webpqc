// This module has nothing but function declarations, so that what signs and
// what verifies share it without anything else of the other.

import { PasetoError } from "../errors.ts";

/**
 * Whether a string has a surrogate which is not one of a pair. With the flag
 * "u", the pairs are read as the code points which they are, so what matches
 * is a lone one.
 */
function hasLoneSurrogate(s: string): boolean {
  return /\p{Cs}/u.test(s);
}

/**
 * Parses a JSON text of the claims of a token, and checks every member of
 * it, at any depth. What makes a token checks so the JSON text which it
 * writes, as what reads one does the one which it reads.
 *
 * - A member named "__proto__" is rejected. `JSON.parse` gives it as an own
 *   property, which is harmless in itself. But an application which copies
 *   the object with assignment, e.g. `Object.assign({}, claims)` or a deep
 *   merge, sets the prototype of the copy to its value: the object would
 *   pollute what it is copied to. No registered claim has the name.
 * - A name or a string with a surrogate which is not one of a pair, which
 *   JSON can have as an escape such as "\ud800", is rejected. It is not
 *   text: UTF-8 cannot encode it, so another implementation, a database or a
 *   URL would replace it, and two values which differ in it, e.g. of "sub",
 *   would be taken for the same.
 *
 * Every object of what is given, at any depth, has no prototype: it has the
 * members of the JSON text and nothing else. One of `JSON.parse` inherits
 * `Object.prototype`, so `claims.admin` of a token which has no "admin" would
 * be whatever something else has put there (prototype pollution), and
 * `claims.constructor` a function. An array is an array.
 *
 * @param json The JSON text.
 * @param name What it is, for the messages, e.g. "claims".
 * @returns What the JSON text is, whose objects have no prototype.
 * @throws {PasetoError} for such a member. What `JSON.parse` throws for what is
 *   not JSON is thrown as it is.
 */
export function parseMembers(json: string, name: string): unknown {
  return JSON.parse(json, (key: string, value: unknown) => {
    if (key === "__proto__") {
      throw new PasetoError(`the ${name} must have no "__proto__"`);
    }
    if (
      hasLoneSurrogate(key) ||
      (typeof value === "string" && hasLoneSurrogate(value))
    ) {
      throw new PasetoError(`the ${name} must have no lone surrogate`);
    }
    // The members of an object are its own, so they are read as they are,
    // and they are set as they are in what has no prototype to set them
    // through.
    return typeof value === "object" && value !== null && !Array.isArray(value)
      ? Object.assign(Object.create(null), value)
      : value;
  });
}
