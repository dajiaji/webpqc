// A recipient of MLKEM768-X25519, with its components as the fallback:
// X25519 of the Web Cryptography API only.
import {
  type CreateKemDecapsulator,
  createMlKem768X25519Decapsulator,
  createX25519Decapsulator,
  hybridKemDecap,
} from "../../../mod.ts";

export async function decap(
  sk: Uint8Array,
  ct: Uint8Array,
  createPq: CreateKemDecapsulator,
): Promise<Uint8Array> {
  const recipient = await createMlKem768X25519Decapsulator(sk, {
    fallback: hybridKemDecap(createPq, createX25519Decapsulator),
  });
  try {
    return await recipient.decap(ct);
  } finally {
    recipient.destroy();
  }
}
