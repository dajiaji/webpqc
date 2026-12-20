// A sender of ML-KEM-768, with the Web Cryptography API only.
import { createMlKem768Encapsulator } from "../../../mod.ts";

export async function encap(
  pk: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return await (await createMlKem768Encapsulator(pk)).encap();
}
