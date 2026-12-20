// A sender of MLKEM768-X25519 for a runtime which may have no X25519: the
// one in TypeScript comes with the application which asks for it.
import {
  type CreateKemEncapsulator,
  createMlKem768X25519Encapsulator,
  createX25519Encapsulator,
  hybridKemEncap,
  x25519,
} from "../../../mod.ts";

export async function encap(
  pk: Uint8Array,
  createPq: CreateKemEncapsulator,
): Promise<[Uint8Array, Uint8Array]> {
  const sender = await createMlKem768X25519Encapsulator(pk, {
    fallback: hybridKemEncap(createPq, createX25519Encapsulator, {
      t: { fallback: x25519 },
    }),
  });
  return await sender.encap();
}
