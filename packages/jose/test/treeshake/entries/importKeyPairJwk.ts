// What a signer needs which checks the key pair of a JWK.
import { importKeyPairJwk, ML_DSA_65 } from "../../../mod.ts";

export function read(
  jwk: unknown,
  derive: (sk: Uint8Array) => Promise<[Uint8Array, Uint8Array]>,
): Promise<[Uint8Array, Uint8Array]> {
  return importKeyPairJwk(ML_DSA_65, jwk, derive);
}
