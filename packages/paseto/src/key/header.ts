/**
 * The header of the PASERK of a key, which tells what the key is for: e.g.
 * "k6.local." for the type "local" of Version 6.
 *
 * @param version The version of PASETO: e.g. "v6".
 * @param type The type of the PASERK: "local", "secret" or "public".
 */
export function keyHeaderOf(version: string, type: string): string {
  return `k${version.slice(1)}.${type}.`;
}
