// This module has nothing but function declarations, so that what signs and
// what verifies share it without anything else of the other.

import { JoseError } from "../errors.ts";

/**
 * Rejects a parameter named "__proto__", at any depth of a header, as a
 * reviver of `JSON.parse` or a replacer of `JSON.stringify`.
 *
 * `JSON.parse` gives such a member as an own property, which is harmless in
 * itself. But an application which copies the header with assignment, e.g.
 * `Object.assign({}, header)` or a deep merge, sets the prototype of the copy
 * to its value: the header would pollute what it is copied to. No header
 * parameter has the name, so a header which has it is neither verified nor
 * signed.
 *
 * @throws {JoseError} for "__proto__".
 */
export function rejectProto(key: string, value: unknown): unknown {
  if (key === "__proto__") {
    throw new JoseError('the header must have no "__proto__"');
  }
  return value;
}
