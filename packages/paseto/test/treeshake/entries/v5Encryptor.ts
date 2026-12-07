// What issues the tokens of "v5.local".
import { createV5Encryptor } from "../../../mod.ts";

export async function issue(
  key: string,
  payload: Uint8Array,
): Promise<string> {
  const encryptor = await createV5Encryptor(key);
  return await encryptor.encrypt(payload);
}
