// What accepts a token: the claims of a JWT which is verified.
import { type JwsVerifier, type JwtClaims, verifyJwt } from "../../../mod.ts";

export async function accept(
  verifier: JwsVerifier,
  jwt: string,
): Promise<JwtClaims> {
  return (await verifyJwt(verifier, jwt)).claims;
}
