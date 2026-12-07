// What writes the claims of a token, for a signer of any version.
import {
  type PasetoClaims,
  type PasetoSigner,
  signClaims,
} from "../../../mod.ts";

export function issue(
  signer: PasetoSigner,
  claims: PasetoClaims,
): Promise<string> {
  return signClaims(signer, claims);
}
