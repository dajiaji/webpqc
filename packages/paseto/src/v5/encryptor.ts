import { encryptorOf } from "../local/encryptor.ts";
import type { PasetoEncryptor } from "../types.ts";
import { keyOfV5 } from "./key.ts";
import { eraseV5, sealV5 } from "./local.ts";

/**
 * Creates an encryptor of "v5.local", which holds a symmetric key: it makes
 * tokens which are encrypted with AES-256-CTR and authenticated with
 * HMAC-SHA384, by the Web Cryptography API of the runtime.
 *
 * The key is a PASERK of the type "local" of Version 5: "k5.local." and
 * the 32 octets of the key in base64url, which {@link encodeV5LocalKey}
 * gives for 32 random octets. It tells what it is for, so that the key of
 * another version or of another purpose is not taken for one of "v5.local".
 * Its octets are given to the runtime, which does not give them back: call
 * `destroy()` of the encryptor to give the key up, when it is no longer needed.
 *
 * @param key A key of "v5.local": the PASERK, which begins with "k5.local.".
 * @returns A promise that resolves to a {@link PasetoEncryptor} instance.
 * @throws {PasetoError} if the key is not a PASERK which is "k5.local." and
 *   32 octets in base64url.
 *
 * @example
 *
 * ```ts
 * import {
 *   createV5Decryptor,
 *   createV5Encryptor,
 *   encodeV5LocalKey,
 * } from "@webpqc/paseto";
 *
 * // "k5.local...."
 * const key = encodeV5LocalKey(crypto.getRandomValues(new Uint8Array(32)));
 *
 * const encryptor = await createV5Encryptor(key);
 * const token = await encryptor.encrypt(new TextEncoder().encode("hello"));
 * encryptor.destroy();
 *
 * const decryptor = await createV5Decryptor(key);
 * const { payload } = await decryptor.decrypt(token);
 * decryptor.destroy();
 * ```
 */
export async function createV5Encryptor(key: string): Promise<PasetoEncryptor> {
  return encryptorOf("v5", await keyOfV5(key), sealV5, eraseV5);
}
