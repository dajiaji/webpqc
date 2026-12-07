// See the comment at the top of ./read.ts.

import { encodeBase64Url } from "../base64url/encode.ts";
import { bytesOf, sizeOfBytes } from "../bytes.ts";
import { PasetoError } from "../errors.ts";
import { keyHeaderOf } from "./header.ts";

/**
 * Writes a key: the PASERK of one type of one version for its octets, which
 * is the header which tells them, and the octets in base64url without
 * padding.
 *
 * @param version The version of PASETO: e.g. "v6".
 * @param type The type of the PASERK: "local", "secret" or "public".
 * @param size The size of the key, in octets.
 * @param octets The octets of the key, which may be anything.
 * @param name Their name, for the message.
 * @returns The PASERK.
 * @throws {PasetoError} if the octets are not a Uint8Array of `size` octets.
 */
export function paserkOf(
  version: string,
  type: string,
  size: number,
  octets: unknown,
  name: string,
): string {
  if (sizeOfBytes(octets) !== size) {
    throw new PasetoError(`${name} must be a Uint8Array of ${size} octets`);
  }
  const copy = bytesOf(octets, name);
  try {
    return keyHeaderOf(version, type) + encodeBase64Url(copy, size);
  } finally {
    copy.fill(0);
  }
}
