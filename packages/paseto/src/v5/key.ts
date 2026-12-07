// This module has nothing but function declarations, as ../bytes.ts.

import { keyOf } from "../key/read.ts";
import { KEY_SIZE } from "../local/key.ts";
import { importV5 } from "./local.ts";

/**
 * Gives a symmetric key of "v5.local" to the runtime, and erases the octets
 * which are read of it here.
 *
 * @param key The key, which may be anything.
 * @throws {PasetoError} if the key is not a PASERK of "k5.local." and 32
 *   octets.
 */
export async function keyOfV5(key: unknown): Promise<CryptoKey> {
  const octets = keyOf(key, "v5", "local", KEY_SIZE);
  try {
    return await importV5(octets);
  } finally {
    octets.fill(0);
  }
}
