// What reads the tokens of "v5.local".
import { createV5Decryptor } from "../../../mod.ts";

export async function read(
  key: string,
  token: string,
): Promise<Uint8Array> {
  const decryptor = await createV5Decryptor(key);
  return (await decryptor.decrypt(token)).payload;
}
