import { decryptorOf } from "../local/decryptor.ts";
import { KEY_SIZE } from "../local/key.ts";
import type { PasetoDecryptor } from "../types.ts";
import { keyOfV5 } from "./key.ts";
import { eraseV5, openV5, V5_TAG_SIZE } from "./local.ts";

/**
 * Creates a decryptor of "v5.local", which holds a symmetric key: it reads
 * the tokens which a {@link PasetoEncryptor} of {@link createV5Encryptor}
 * makes with the same key, and no others.
 *
 * The key is a PASERK of the type "local" of Version 5, as
 * {@link encodeV5LocalKey} gives it: the key of another version or of
 * another purpose is rejected.
 * Its octets are given to the runtime, which does not give them back: call
 * `destroy()` of the decryptor to give the key up, when it is no longer needed.
 *
 * @param key A key of "v5.local": the PASERK, which begins with "k5.local.".
 * @returns A promise that resolves to a {@link PasetoDecryptor} instance.
 * @throws {PasetoError} if the key is not a PASERK which is "k5.local." and
 *   32 octets in base64url.
 *
 * @example
 *
 * ```ts
 * import { createV5Decryptor } from "@webpqc/paseto";
 *
 * // The key: "k5.local...."
 * async function decrypt(key: string, token: string) {
 *   const decryptor = await createV5Decryptor(key);
 *   const { payload, footer } = await decryptor.decrypt(token);
 *   decryptor.destroy();
 *   return { payload, footer };
 * }
 * ```
 */
export async function createV5Decryptor(key: string): Promise<PasetoDecryptor> {
  return decryptorOf(
    "v5",
    KEY_SIZE + V5_TAG_SIZE,
    await keyOfV5(key),
    openV5,
    eraseV5,
  );
}
