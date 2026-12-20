// What generates a key pair of MLKEM768-X25519, with its components as the
// fallback. The post-quantum component is the application's: @webpqc/mlkem
// is not a part of the package.
import {
  type DeriveKemKeyPair,
  deriveX25519KeyPair,
  generateMlKem768X25519KeyPair,
  hybridKemKeyGen,
} from "../../../mod.ts";

export function generate(
  derivePq: DeriveKemKeyPair,
): Promise<[Uint8Array, Uint8Array]> {
  return generateMlKem768X25519KeyPair({
    fallback: hybridKemKeyGen(derivePq, deriveX25519KeyPair),
  });
}
