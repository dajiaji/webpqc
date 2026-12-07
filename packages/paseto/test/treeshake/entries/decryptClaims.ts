// What reads the claims of a token, for a decryptor of any version.
import {
  decryptClaims,
  type PasetoClaims,
  type PasetoDecryptor,
} from "../../../mod.ts";

export async function read(
  decryptor: PasetoDecryptor,
  token: string,
): Promise<PasetoClaims> {
  return (await decryptClaims(decryptor, token)).claims;
}
