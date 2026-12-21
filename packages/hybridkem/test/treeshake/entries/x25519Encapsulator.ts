// A sender of MLKEM768-X25519, with its components as the fallback: X25519
// of the Web Cryptography API only.
import {
  type CreateKemEncapsulator,
  createMlKem768X25519Encapsulator,
  createX25519Encapsulator,
  hybridKemEncap,
} from "../../../mod.ts";

export async function encap(
  pk: Uint8Array,
  createPq: CreateKemEncapsulator,
): Promise<[Uint8Array, Uint8Array]> {
  const sender = await createMlKem768X25519Encapsulator(pk, {
    fallback: hybridKemEncap(createPq, createX25519Encapsulator),
  });
  return await sender.encap();
}
