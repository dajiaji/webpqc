// See the comment at the top of ./encryptor.ts.

import { asciiOf } from "../bytes.ts";
import { PasetoError } from "../errors.ts";
import { partsOf, readOptionsOf } from "../token/read.ts";
import type {
  PasetoDecryptOptions,
  PasetoDecryptor,
  PasetoDecryptResult,
} from "../types.ts";

/**
 * The decryption of a version: gives the payload of a body, which is the
 * nonce, the ciphertext and the tag, or undefined if the tag is not the one
 * of the body, of the footer and of the implicit assertion.
 *
 * @typeParam K What holds the key.
 */
export type Open<K> = (
  key: K,
  header: Uint8Array,
  body: Uint8Array,
  footer: Uint8Array,
  implicit: Uint8Array,
) =>
  | Uint8Array
  | undefined
  | Promise<Uint8Array | undefined>;

/**
 * Creates what decrypts the tokens of the purpose "local" of a version.
 *
 * @param version The version: e.g. "v5".
 * @param minSize The least octets of a body: the nonce and the tag.
 * @param key What holds the key, which the instance owns.
 * @param open The decryption of the version.
 * @param erase What erases the key.
 */
export function decryptorOf<K>(
  version: string,
  minSize: number,
  key: K,
  open: Open<K>,
  erase: (key: K) => void,
): PasetoDecryptor {
  const header = `${version}.local.`;
  let held: K | undefined = key;
  // Nothing but what the interface has is given, as of an encryptor.
  return Object.freeze({
    version,
    purpose: "local" as const,
    decrypt: async (
      token: string,
      opts?: PasetoDecryptOptions,
    ): Promise<PasetoDecryptResult> => {
      if (held === undefined) {
        throw new PasetoError("the decryptor is destroyed");
      }
      const options = readOptionsOf(opts);
      const { body, footer } = partsOf(token, header, minSize, options);
      const payload = await open(
        held,
        asciiOf(header),
        body,
        footer,
        options.implicit,
      );
      // One message for whatever is wrong with what is authenticated: the
      // key, the nonce, the ciphertext, the footer or the implicit
      // assertion.
      if (payload === undefined) {
        throw new PasetoError("the token is not authentic");
      }
      return { payload, footer };
    },
    destroy: (): void => {
      if (held !== undefined) {
        erase(held);
        held = undefined;
      }
    },
  });
}
