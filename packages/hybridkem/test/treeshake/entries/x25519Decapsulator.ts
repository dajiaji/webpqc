// A recipient of MLKEM768-X25519, with X25519 of the Web Cryptography API
// only.
import {
  createHybridKemDecapsulator,
  type CreateKemDecapsulator,
  createX25519Decapsulator,
} from "../../../mod.ts";

export async function decap(
  sk: Uint8Array,
  ct: Uint8Array,
  createPq: CreateKemDecapsulator,
): Promise<Uint8Array> {
  const recipient = await createHybridKemDecapsulator(
    sk,
    createPq,
    createX25519Decapsulator,
  );
  try {
    return await recipient.decap(ct);
  } finally {
    recipient.destroy();
  }
}
