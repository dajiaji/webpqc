// This module has nothing but function declarations, as ./bytes.ts.

/**
 * Reads a parameter of a JWK or of a JWS header which the object has itself,
 * and not one which it inherits.
 *
 * What a parsed JWK or header has is the object's own parameters alone. One of
 * its prototype, e.g. of `Object.prototype` which something else has polluted,
 * would otherwise be taken for a parameter which the JWK or the header has:
 * "pub" of a JWK which has none, or "alg" of a header which has none.
 *
 * @param params The JWK or the header.
 * @param name The name of the parameter.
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
