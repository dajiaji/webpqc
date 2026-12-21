// A sender of MLKEM768-P256, with its components as the fallback.
import {
  type CreateKemEncapsulator,
  createMlKem768P256Encapsulator,
  createP256Encapsulator,
  hybridKemEncap,
} from "../../../mod.ts";

export async function encap(
  pk: Uint8Array,
  createPq: CreateKemEncapsulator,
): Promise<[Uint8Array, Uint8Array]> {
  const sender = await createMlKem768P256Encapsulator(pk, {
    fallback: hybridKemEncap(createPq, createP256Encapsulator),
  });
  return await sender.encap();
}
