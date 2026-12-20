// Key generation of ML-KEM-1024, with the Web Cryptography API only.
import {
  deriveMlKem1024KeyPair,
  generateMlKem1024KeyPair,
} from "../../../mod.ts";

export async function keyPairs(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array][]> {
  return [
    await generateMlKem1024KeyPair(),
    await deriveMlKem1024KeyPair(seed),
  ];
}
