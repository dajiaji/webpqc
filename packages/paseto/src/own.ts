// This module has nothing but function declarations, as ./bytes.ts.

/**
 * Reads an option or a claim which the object has itself, and not one which
 * it inherits.
 *
 * What the options or the parsed claims have is the object's own members
 * alone. One of its prototype, e.g. of `Object.prototype` which something
 * else has polluted, would otherwise be taken for a member which the object
 * has: `nonExpiring` of options which have none, or "exp" of claims which
 * have none.
 *
 * @param params The options or the claims.
 * @param name The name of the member.
 * @returns The value, or `undefined` if the object does not have it itself.
 */
export function ownOf(params: object, name: string): unknown {
  // Not `Object.hasOwn`: dnt adds a polyfill of what is newer than the
  // target of the npm build to every entry point, i.e. code which runs when
  // the package is loaded, and which a bundler may keep in every bundle.
  return Object.getOwnPropertyDescriptor(params, name) === undefined
    ? undefined
    : (params as Record<string, unknown>)[name];
}
