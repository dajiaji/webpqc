// What encrypts and what decrypts are separate modules: an application which
// only reads tokens does not bundle what makes them.

import { asciiOf, bytesOf } from "../bytes.ts";
import { PasetoError } from "../errors.ts";
import { tokenOf, writeOptionsOf } from "../token/write.ts";
import type { PasetoEncryptOptions, PasetoEncryptor } from "../types.ts";
import { KEY_SIZE } from "./key.ts";

/**
 * The encryption of a version: gives the nonce, the ciphertext and the tag,
 * which are the body of the token.
 *
 * @typeParam K What holds the key.
 */
export type Seal<K> = (
  key: K,
  header: Uint8Array,
  nonce: Uint8Array,
  payload: Uint8Array,
  footer: Uint8Array,
  implicit: Uint8Array,
) => Uint8Array | Promise<Uint8Array>;

/**
 * Creates what encrypts the tokens of the purpose "local" of a version.
 *
 * @param version The version: e.g. "v5".
 * @param key What holds the key, which the instance owns.
 * @param seal The encryption of the version.
 * @param erase What erases the key.
 */
export function encryptorOf<K>(
  version: string,
  key: K,
  seal: Seal<K>,
  erase: (key: K) => void,
): PasetoEncryptor {
  const header = `${version}.local.`;
  let held: K | undefined = key;
  // Nothing but what the interface has is given: who is given the instance
  // can neither read the key nor replace what handles it.
  return Object.freeze({
    version,
    purpose: "local" as const,
    encrypt: async (
      payload: Uint8Array,
      opts?: PasetoEncryptOptions,
    ): Promise<string> => {
      if (held === undefined) {
        throw new PasetoError("the encryptor is destroyed");
      }
      const { footer, implicit } = writeOptionsOf(opts);
      const m = bytesOf(payload, "payload");
      try {
        // Fresh for each token: a key must not encrypt two of them with one
        // nonce.
        const nonce = crypto.getRandomValues(new Uint8Array(KEY_SIZE));
        const body = await seal(
          held,
          asciiOf(header),
          nonce,
          m,
          footer,
          implicit,
        );
        return tokenOf(header, body, footer);
      } finally {
        m.fill(0);
      }
    },
    destroy: (): void => {
      if (held !== undefined) {
        erase(held);
        held = undefined;
      }
    },
  });
}
