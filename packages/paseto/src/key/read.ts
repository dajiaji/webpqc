// This module has nothing but function declarations, as ../bytes.ts. What
// reads a key and what writes one (./write.ts) are separate modules: what
// makes or reads tokens only reads its key.

import { decodeBase64Url } from "../base64url/decode.ts";
import { encodedLength } from "../base64url/length.ts";
import { PasetoError } from "../errors.ts";
import { keyHeaderOf } from "./header.ts";

/**
 * Reads a key, which is a PASERK of one type of one version: the header
 * which tells them, and the octets of the key in base64url without padding.
 *
 * A key is its octets together with what they are for (Algorithm Lucidity of
 * the specification of PASETO). Octets alone are not taken for a key, and
 * neither is the key of another version or of another type, even where it
 * has as many octets: a key of "v5.local" is not one of "v6.local", and the
 * seed of a signer is not a symmetric key.
 *
 * @param key The key, which may be anything.
 * @param version The version of PASETO: e.g. "v6".
 * @param type The type of the PASERK: "local", "secret" or "public".
 * @param size The size of the key, in octets.
 * @returns The octets of the key, in an array of its own.
 * @throws {PasetoError} if the key is not a string which is the header and
 *   the one encoding of `size` octets.
 */
export function keyOf(
  key: unknown,
  version: string,
  type: string,
  size: number,
): Uint8Array {
  const header = keyHeaderOf(version, type);
  // Nothing but a string of the length of the header and of the octets is
  // decoded. The decoder takes the one encoding of the octets: no padding,
  // no other character, and no other part after them.
  const octets = typeof key === "string" &&
      key.length === header.length + encodedLength(size) &&
      key.startsWith(header)
    ? decodeBase64Url(key.slice(header.length))
    : undefined;
  if (octets === undefined) {
    // Nothing of the key is in the message.
    throw new PasetoError(
      `key must be a PASERK which is "${header}" and ${size} octets in base64url`,
    );
  }
  return octets;
}
