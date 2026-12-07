// A sender of MLKEM768-P256.
import {
  createHybridKemEncapsulator,
  type CreateKemEncapsulator,
  createP256Encapsulator,
} from "../../../mod.ts";

export async function encap(
  pk: Uint8Array,
  createPq: CreateKemEncapsulator,
): Promise<[Uint8Array, Uint8Array]> {
  const sender = await createHybridKemEncapsulator(
    pk,
    createPq,
    createP256Encapsulator,
  );
  return await sender.encap();
}
