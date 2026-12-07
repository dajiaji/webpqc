// What generates a key pair of MLKEM768-X25519. The post-quantum component
// is the application's: @webpqc/mlkem is not a part of the package.
import {
  type DeriveKemKeyPair,
  deriveX25519KeyPair,
  generateHybridKemKeyPair,
} from "../../../mod.ts";

export function generate(
  derivePq: DeriveKemKeyPair,
): Promise<[Uint8Array, Uint8Array]> {
  return generateHybridKemKeyPair(derivePq, deriveX25519KeyPair);
}
