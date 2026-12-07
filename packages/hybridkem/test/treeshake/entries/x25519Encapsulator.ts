// A sender of MLKEM768-X25519, with X25519 of the Web Cryptography API only.
import {
  createHybridKemEncapsulator,
  type CreateKemEncapsulator,
  createX25519Encapsulator,
} from "../../../mod.ts";

export async function encap(
  pk: Uint8Array,
  createPq: CreateKemEncapsulator,
): Promise<[Uint8Array, Uint8Array]> {
  const sender = await createHybridKemEncapsulator(
    pk,
    createPq,
    createX25519Encapsulator,
  );
  return await sender.encap();
}
