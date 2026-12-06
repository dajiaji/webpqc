// What checks what the key of a JWK is for, without taking the key out.
import { checkJwkUsage } from "../../../mod.ts";

export function check(jwk: unknown): void {
  checkJwkUsage(jwk, { use: "sig", keyOps: ["verify"] });
}
