// What issues a token: the JWT of claims.
import { type JwsSigner, type JwtClaims, signJwt } from "../../../mod.ts";

export function issue(signer: JwsSigner, claims: JwtClaims): Promise<string> {
  return signJwt(signer, claims);
}
