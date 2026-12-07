// What issues the tokens of "v6.local".
import { createV6Encryptor } from "../../../mod.ts";

export async function issue(
  key: string,
  payload: Uint8Array,
): Promise<string> {
  const encryptor = await createV6Encryptor(key);
  return await encryptor.encrypt(payload);
}
