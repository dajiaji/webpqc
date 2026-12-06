// This module has nothing but function declarations, as ./bytes.ts.

import { ownOf } from "./own.ts";

/**
 * Gives the strings of an array, each read once and only if the array has it
 * itself, or undefined for what is not an array of strings. Nothing of the
 * array is called, such as `includes`, which an array of a JWK or of the
 * claims of a JWT might have as its own, to tell what it does not have.
 */
export function stringsOf(value: unknown): string[] | undefined {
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
