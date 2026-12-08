// This module has nothing but function declarations, as ../bytes.ts.

import { PasetoError } from "../errors.ts";

/**
 * Checks the names of the members of a JSON text which is read, at any depth,
 * as they are written in it. The text must be one which `JSON.parse` has
 * taken: it is not validated here.
 *
 * - A member named "__proto__" is rejected. `JSON.parse` gives it as an own
 *   property, which is harmless in itself. But an application which copies
 *   the object with assignment, e.g. `Object.assign({}, claims)` or a deep
 *   merge, sets the prototype of the copy to its value: the object would
 *   pollute what it is copied to. No registered claim has the name. It is looked for in the text, and not in what `JSON.parse`
 *   gives: `JSON.parse` of LLRT (v0.10.0-beta) takes it for the prototype of
 *   the object, and not for a member.
 * - Two members of one name in one object are rejected. `JSON.parse` takes
 *   the last of them, but another implementation may take the first, and the
 *   names of an object of the claims of a PASETO have to be unique (Payload
 *   Processing of the specification): the two would read another "exp" or
 *   "sub" of one token.
 *
 * Names are compared as they are decoded, so "exp" and "\u0065xp" are one
 * name.
 *
 * @param json The JSON text.
 * @param name What it is, for the messages, e.g. "claims".
 * @throws {PasetoError} for such a member.
 */
export function checkNames(json: string, name: string): void {
  // The names of each object which is open, or undefined for an array: not
  // by recursion, so that a text of any depth is read.
  const stack: (Set<string> | undefined)[] = [];
  // Whether the next string is a name: after "{", or after "," in an object.
  let isName = false;
  for (let i = 0; i < json.length; i++) {
    const c = json.charCodeAt(i);
    if (c === 0x22) { // '"'
      let j = i + 1;
      // A backslash escapes the next character, which may be '"'.
      while (json.charCodeAt(j) !== 0x22) {
        j += json.charCodeAt(j) === 0x5c ? 2 : 1;
      }
      if (isName) {
        const member = JSON.parse(json.slice(i, j + 1)) as string;
        const names = stack[stack.length - 1]!;
        if (member === "__proto__") {
          throw new PasetoError(`the ${name} must have no "__proto__"`);
        }
        if (names.has(member)) {
          throw new PasetoError(
            `the ${name} must have no two members of one name`,
          );
        }
        names.add(member);
        isName = false;
      }
      i = j;
    } else if (c === 0x7b) { // "{"
      stack.push(new Set());
      isName = true;
    } else if (c === 0x5b) { // "["
      stack.push(undefined);
      isName = false;
    } else if (c === 0x7d || c === 0x5d) { // "}" or "]"
      stack.pop();
      isName = false;
    } else if (c === 0x2c) { // ","
      isName = stack[stack.length - 1] !== undefined;
    }
  }
}
