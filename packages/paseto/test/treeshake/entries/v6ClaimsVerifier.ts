// A whole verifier: the claims of the tokens of "v6.public".
import {
  type CreateMlDsaVerifier,
  createV6Verifier,
  type PasetoClaims,
  verifyClaims,
} from "../../../mod.ts";

export async function read(
  key: string,
  createVerifier: CreateMlDsaVerifier,
  token: string,
): Promise<PasetoClaims> {
  const verifier = await createV6Verifier(key, createVerifier);
  return (await verifyClaims(verifier, token, { audience: "app" })).claims;
}
