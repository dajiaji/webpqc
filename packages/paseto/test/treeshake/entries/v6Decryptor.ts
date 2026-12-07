// What reads the tokens of "v6.local".
import { createV6Decryptor } from "../../../mod.ts";

export async function read(
  key: string,
  token: string,
): Promise<Uint8Array> {
  const decryptor = await createV6Decryptor(key);
  return (await decryptor.decrypt(token)).payload;
}
