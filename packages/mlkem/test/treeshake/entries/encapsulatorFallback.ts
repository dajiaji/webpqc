// A sender of ML-KEM-768, with its fallback.
import { createMlKem768Encapsulator, mlKem768Encap } from "../../../mod.ts";

export async function encap(
  pk: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  const sender = await createMlKem768Encapsulator(pk, {
    fallback: mlKem768Encap,
  });
  return await sender.encap();
}
