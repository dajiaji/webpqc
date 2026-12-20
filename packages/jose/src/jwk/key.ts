import { sizeOfBytes } from "../bytes.ts";
import { JoseError } from "../errors.ts";

/**
 * Encodes a key of `size` octets to base64url, as the value of a JWK
 * parameter.
 *
 * @param key The key.
 * @param size The size which the algorithm gives the key, in octets.
 * @param name The name of the argument, for the message of the error.
 * @param encode What encodes it: `encodeBase64Url` for a private key, and
 *   `encodePublicBase64Url` for a public key.
 * @throws {JoseError} if the key is not a Uint8Array of the size.
 */
export function encodeKey(
  key: Uint8Array,
  size: number,
  name: string,
  encode: (bytes: Uint8Array, n: number) => string,
): string {
  if (sizeOfBytes(key) !== size) {
    throw new JoseError(`${name} must be a Uint8Array of ${size} octets`);
  }
  return encode(key, size);
}
