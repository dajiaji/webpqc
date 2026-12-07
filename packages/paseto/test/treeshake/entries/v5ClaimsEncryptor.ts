// A whole issuer: the claims of the tokens of "v5.local".
import {
  createV5Encryptor,
  encryptClaims,
  type PasetoClaims,
} from "../../../mod.ts";

export async function issue(
  key: string,
  claims: PasetoClaims,
): Promise<string> {
  const encryptor = await createV5Encryptor(key);
  return await encryptClaims(encryptor, claims, { expiresIn: 300 });
}
