// What makes a public key of "v5.public" out of the one of ML-DSA-87, and
// nothing which takes it.
import { encodeV5PublicKey } from "../../../mod.ts";

export function keyOf(pk: Uint8Array): string {
  return encodeV5PublicKey(pk);
}
