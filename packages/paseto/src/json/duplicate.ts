/**
 * Whether a JSON text has an object with two members of one name, at any
 * depth. The text must be one which `JSON.parse` has taken: it is not
 * validated here.
 *
 * `JSON.parse` takes the last of them, but another implementation may take
 * the first, and the names of an object of the claims of a PASETO have to be
 * unique (Payload Processing of the specification): the two would read
 * another "exp" or "sub" of one token. Names are compared as they are
 * decoded, so "exp" and "\u0065xp" are one name.
 */
export function hasDuplicateName(json: string): boolean {
  // The names of each object which is open, or undefined for an array.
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
        const name = JSON.parse(json.slice(i, j + 1)) as string;
        const names = stack[stack.length - 1]!;
        if (names.has(name)) {
          return true;
        }
        names.add(name);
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
  return false;
}
