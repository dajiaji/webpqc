// What reads the claims of a token, for a verifier of any version.
import {
  type PasetoClaims,
  type PasetoVerifier,
  verifyClaims,
} from "../../../mod.ts";

export async function read(
  verifier: PasetoVerifier,
  token: string,
): Promise<PasetoClaims> {
  return (await verifyClaims(verifier, token)).claims;
}
