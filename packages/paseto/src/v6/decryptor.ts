import { decryptorOf } from "../local/decryptor.ts";
import { keyOf } from "../key/read.ts";
import { KEY_SIZE } from "../local/key.ts";
import type { PasetoDecryptor } from "../types.ts";
import { eraseV6, openV6, V6_TAG_SIZE } from "./local.ts";

/**
 * Creates a decryptor of "v6.local", which holds a symmetric key: it reads
 * the tokens which a {@link PasetoEncryptor} of {@link createV6Encryptor}
 * makes with the same key, and no others.
 *
 * The key is a PASERK of the type "local" of Version 6, as
 * {@link encodeV6LocalKey} gives it: the key of another version or of
 * another purpose is rejected.
 * Its octets are held in an array of the decryptor: call `destroy()` of the
 * decryptor to erase them, when it is no longer needed.
 *
 * @param key A key of "v6.local": the PASERK, which begins with "k6.local.".
 * @returns A promise that resolves to a {@link PasetoDecryptor} instance.
 * @throws {PasetoError} if the key is not a PASERK which is "k6.local." and
 *   32 octets in base64url.
 *
 * @example
 *
 * ```ts
 * import { createV6Decryptor } from "@webpqc/paseto";
 *
 * // The key: "k6.local...."
 * async function decrypt(key: string, token: string) {
 *   const decryptor = await createV6Decryptor(key);
 *   const { payload, footer } = await decryptor.decrypt(token);
 *   decryptor.destroy();
 *   return { payload, footer };
 * }
 * ```
 */
export function createV6Decryptor(key: string): Promise<PasetoDecryptor> {
  return new Promise((resolve) =>
    resolve(
      decryptorOf(
        "v6",
        KEY_SIZE + V6_TAG_SIZE,
        keyOf(key, "v6", "local", KEY_SIZE),
        openV6,
        eraseV6,
      ),
    )
  );
}
