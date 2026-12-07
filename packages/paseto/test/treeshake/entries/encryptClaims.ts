// What writes the claims of a token, for an encryptor of any version.
import {
  encryptClaims,
  type PasetoClaims,
  type PasetoEncryptor,
} from "../../../mod.ts";

export function issue(
  encryptor: PasetoEncryptor,
  claims: PasetoClaims,
): Promise<string> {
  return encryptClaims(encryptor, claims);
}
