// Key generation of ML-KEM-768, with its fallback.
import { generateMlKem768KeyPair, mlKem768KeyGen } from "../../../mod.ts";

export function keyPair(): Promise<[Uint8Array, Uint8Array]> {
  return generateMlKem768KeyPair({ fallback: mlKem768KeyGen });
}
