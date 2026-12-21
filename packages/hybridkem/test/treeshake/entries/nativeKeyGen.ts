// Key generation of MLKEM768-P256, with the Web Cryptography API only.
import {
  deriveMlKem768P256KeyPair,
  generateMlKem768P256KeyPair,
} from "../../../mod.ts";

export async function keyPairs(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array][]> {
  return [
    await generateMlKem768P256KeyPair(),
    await deriveMlKem768P256KeyPair(seed),
  ];
}
