import { encryptorOf } from "../local/encryptor.ts";
import { keyOf } from "../key/read.ts";
import { KEY_SIZE } from "../local/key.ts";
import type { PasetoEncryptor } from "../types.ts";
import { eraseV6, sealV6 } from "./local.ts";

/**
 * Creates an encryptor of "v6.local", which holds a symmetric key: it makes
 * tokens which are encrypted with XChaCha20 and authenticated with BLAKE2b.
 *
 * The key is a PASERK of the type "local" of Version 6: "k6.local." and
 * the 32 octets of the key in base64url, which {@link encodeV6LocalKey}
 * gives for 32 random octets. It tells what it is for, so that the key of
 * another version or of another purpose is not taken for one of "v6.local".
 * Its octets are held in an array of the encryptor: call `destroy()` of the
 * encryptor to erase them, when it is no longer needed.
 *
 * @param key A key of "v6.local": the PASERK, which begins with "k6.local.".
 * @returns A promise that resolves to a {@link PasetoEncryptor} instance.
 * @throws {PasetoError} if the key is not a PASERK which is "k6.local." and
 *   32 octets in base64url.
 *
 * @example
 *
 * ```ts
 * import {
 *   createV6Decryptor,
 *   createV6Encryptor,
 *   encodeV6LocalKey,
 * } from "@webpqc/paseto";
 *
 * // "k6.local...."
 * const key = encodeV6LocalKey(crypto.getRandomValues(new Uint8Array(32)));
 *
 * const encryptor = await createV6Encryptor(key);
 * const token = await encryptor.encrypt(new TextEncoder().encode("hello"));
 * encryptor.destroy();
 *
 * const decryptor = await createV6Decryptor(key);
 * const { payload } = await decryptor.decrypt(token);
 * decryptor.destroy();
 * ```
 */
export function createV6Encryptor(key: string): Promise<PasetoEncryptor> {
  return new Promise((resolve) =>
    resolve(
      encryptorOf("v6", keyOf(key, "v6", "local", KEY_SIZE), sealV6, eraseV6),
    )
  );
}
