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
 * Copies what `JSON.parse` gives, and checks every string of it, names
 * included, at any depth: see {@link parseMembers}.
 *
 * @param value What `JSON.parse` gives.
 * @param name What it is, for the messages, e.g. "claims".
 * @returns The value, with every object in it copied to one without a
 *   prototype.
 */
function membersOf(value: unknown, name: string): unknown {
  // Where the copy of the value is set, as a member is.
  const root: Record<string, unknown> = Object.create(null);
  // What is left to copy, where to set its copy, and under which name: not
  // by recursion, which a text of a few thousand levels, e.g. of arrays in
  // arrays, would make throw a RangeError. They are taken in the order of
  // the text, so that the members of a copy are in the order of theirs.
  const todo: [unknown, Record<string, unknown>, string][] = [[
    value,
    root,
    "",
  ]];
  while (todo.length > 0) {
    const [item, to, key] = todo.pop()!;
    for (const s of [key, item]) {
      if (typeof s === "string" && hasLoneSurrogate(s)) {
        throw new PasetoError(`the ${name} must have no lone surrogate`);
      }
    }
    let copy = item;
    // An object or an array. Not anything else: a number, a boolean, null,
    // or a string which is checked.
    if (item && typeof item === "object") {
      // An object without a prototype, so that a member is set as it is,
      // whatever its name, and nothing but the members is read of the copy.
      copy = Array.isArray(item) ? [] : Object.create(null);
      // The members of what JSON.parse gives are its own.
      const members = Object.entries(item);
      for (let k = members.length; k-- > 0;) {
        todo.push([
          members[k][1],
          copy as Record<string, unknown>,
          members[k][0],
        ]);
      }
    }
    to[key] = copy;
  }
  return root[""];
}

/**
 * Parses a JSON text of the claims of a token, and checks every string of
 * it, names included, at any depth. What makes a token checks so the JSON
 * text which it writes, as what reads one does the one which it reads.
 *
 * Every object of what is given, at any depth, has no prototype: it has the
 * members of the JSON text and nothing else. One of `JSON.parse` inherits
 * `Object.prototype`, so `claims.admin` of a token which has no "admin" would
 * be whatever something else has put there (prototype pollution), and
 * `claims.constructor` a function. An array is an array.
 *
 * A name or a string with a surrogate which is not one of a pair, which JSON
 * can have as an escape such as "\ud800", is rejected. It is not text: UTF-8
 * cannot encode it, so another implementation, a database or a URL would
 * replace it, and two values which differ in it, e.g. of "sub", would be
 * taken for the same.
 *
 * A member named "__proto__" is not rejected here, but of the JSON text: by
 * {@link checkNames} for what is read, and by `stringifyObject` for what is
 * written. `JSON.parse` of LLRT (v0.10.0-beta) takes it for the prototype of
 * the object, so it is not in what is walked here, nor in what is given.
 *
 * What `JSON.parse` gives is walked here, and not by a reviver, which not
 * every runtime calls: `JSON.parse` of LLRT ignores it. Nor by recursion, so
 * that a text of any depth which `JSON.parse` takes is checked.
 *
 * @param json The JSON text.
 * @param name What it is, for the messages, e.g. "claims".
 * @returns What the JSON text is, whose objects have no prototype.
 * @throws {PasetoError} for such a string. What `JSON.parse` throws for what is
 *   not JSON is thrown as it is.
 */
export function parseMembers(json: string, name: string): unknown {
  return membersOf(JSON.parse(json), name);
}
