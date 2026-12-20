// A sender of MLKEM768-X25519, with the Web Cryptography API only: nothing
// of the components, of the combiner or of the hash functions.
import { createMlKem768X25519Encapsulator } from "../../../mod.ts";

export async function encap(
  pk: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return await (await createMlKem768X25519Encapsulator(pk)).encap();
}
