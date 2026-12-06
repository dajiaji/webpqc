import { JoseError } from "../errors.ts";
import { ownOf } from "../own.ts";
import type { JwkUsage } from "./types.ts";

/**
 * Gives the strings of an array, each read once and only if the array has it
 * itself, or undefined for what is not an array of strings. Nothing of the
 * array is called, such as `includes`, which an array of a JWK might have as
 * its own, to tell what it does not have.
 */
function stringsOf(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const strings: string[] = [];
  const length = value.length;
  for (let i = 0; i < length; i++) {
    const s = ownOf(value, `${i}`);
    if (typeof s !== "string") {
      return undefined;
    }
    strings[i] = s;
  }
  return strings;
}

/**
 * Checks that a JWK is for what a key is to be used for, by its parameters
 * "use" and "key_ops" (RFC 7517, Section 4), as the Web Cryptography API
 * checks them against the usages of a key which it imports.
 *
 * - "use", if the JWK has it, has to be a string, and the one of the usage,
 *   e.g. "sig", if the usage has `use`.
 * - "key_ops", if the JWK has it, has to be an array of distinct strings
 *   (RFC 7517, Section 4.3), and to have every one of the usage, e.g.
 *   "verify", if the usage has `keyOps`.
 *
 * A JWK which does not have a parameter is not checked for it, as the
 * parameters are optional. Nor is anything else of the JWK checked: call it
 * together with a function which takes the key out of it, such as
 * {@link importPublicJwk}. It is a function of its own so that an
 * application which does not check them does not bundle it.
 *
 * A parameter is read only if the object has it itself, as the import
 * functions read them, and so is a member of the usage.
 *
 * @param jwk The JWK, e.g. the result of `JSON.parse`.
 * @param usage What the key is to be used for: see {@link JwkUsage}.
 * @throws {JoseError} if the JWK is not an object, if its "use" or "key_ops"
 *   is not valid, if the usage is not valid, or if the JWK is not for what the
 *   usage tells.
 *
 * @example
 *
 * ```ts
 * import { checkJwkUsage, importPublicJwk, ML_DSA_65 } from "@webpqc/jose";
 * import { createMlDsa65Verifier } from "@webpqc/mldsa";
 *
 * async function verifierOf(jwk: unknown) {
 *   // Not a key which is for encryption, or which does not verify.
 *   checkJwkUsage(jwk, { use: "sig", keyOps: ["verify"] });
 *   return await createMlDsa65Verifier(importPublicJwk(ML_DSA_65, jwk));
 * }
 * ```
 */
export function checkJwkUsage(jwk: unknown, usage: JwkUsage): void {
  if (typeof jwk !== "object" || jwk === null) {
    throw new JoseError("jwk must be an object");
  }
  if (typeof usage !== "object" || usage === null) {
    throw new JoseError("usage must be an object");
  }
  const use = ownOf(usage, "use");
  if (use !== undefined && typeof use !== "string") {
    throw new JoseError("use must be a string");
  }
  const keyOpsOfUsage = ownOf(usage, "keyOps");
  const keyOps = keyOpsOfUsage === undefined ? [] : stringsOf(keyOpsOfUsage);
  if (keyOps === undefined) {
    throw new JoseError("keyOps must be an array of strings");
  }
  // The parameters which the JWK has are checked whatever the usage tells,
  // as a JWK which has one which is not valid is not valid.
  const value = ownOf(jwk, "use");
  if (value !== undefined && typeof value !== "string") {
    throw new JoseError('"use" must be a string');
  }
  if (use !== undefined && value !== undefined && value !== use) {
    throw new JoseError(`"use" must be "${use}"`);
  }
  const keyOpsOfJwk = ownOf(jwk, "key_ops");
  if (keyOpsOfJwk !== undefined) {
    const ops = stringsOf(keyOpsOfJwk);
    // A local set of them, which is all that is asked from here on.
    const set = new Set<string>();
    for (let i = 0; ops !== undefined && i < ops.length; i++) {
      set.add(ops[i]);
    }
    if (ops === undefined || set.size !== ops.length) {
      throw new JoseError('"key_ops" must be an array of distinct strings');
    }
    for (let i = 0; i < keyOps.length; i++) {
      if (!set.has(keyOps[i])) {
        throw new JoseError(`"key_ops" must have "${keyOps[i]}"`);
      }
    }
  }
}
