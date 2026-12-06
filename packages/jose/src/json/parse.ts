// This module has nothing but function declarations, as ../bytes.ts.

import { JoseError } from "../errors.ts";
import { hasDuplicateName } from "./duplicate.ts";
import { parseMembers } from "./member.ts";

/**
 * Reads a JSON object in UTF-8: a JWS header, or the claims of a JWT.
 *
 * @param octets The UTF-8 of the JSON text, or undefined for what could not
 *   be decoded to octets, which is rejected.
 * @param name What it is, for the messages, e.g. "header".
 * @param message The message for what is not a JSON object.
 * @returns The object, of which no member is checked but as
 *   {@link parseMembers} does.
 * @throws {JoseError} if it is not a JSON object in UTF-8, or if it has a
 *   member named "__proto__", a lone surrogate, or two members of one name,
 *   at any depth.
 */
export function objectOf(
  octets: Uint8Array | undefined,
  name: string,
  message: string,
): Record<string, unknown> {
  let json: string | undefined;
  let object: unknown;
  try {
    // Nothing is not JSON either. With `fatal`, octets which are not UTF-8
    // are thrown for, and not replaced: two values which differ in them,
    // e.g. of "kid", would be taken for the same. With `ignoreBOM`, a byte
    // order mark is left where it is, which is not JSON.
    json = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      octets,
    );
    // The reviver throws for what parseMembers rejects, at any depth.
    object = parseMembers(json, name);
  } catch (e) {
    // What parseMembers throws is thrown as it is. Not UTF-8 or not JSON:
    // rejected below.
    if (e instanceof JoseError) {
      throw e;
    }
  }
  if (typeof object !== "object" || object === null || Array.isArray(object)) {
    throw new JoseError(message);
  }
  // Only a text which JSON.parse has taken is looked into.
  if (hasDuplicateName(json!)) {
    throw new JoseError(`the ${name} must have no two members of one name`);
  }
  return object as Record<string, unknown>;
}
