// A recipient of MLKEM1024-P384.
import {
  createHybridKemDecapsulator,
  type CreateKemDecapsulator,
  createP384Decapsulator,
} from "../../../mod.ts";

export async function decap(
  sk: Uint8Array,
  ct: Uint8Array,
  createPq: CreateKemDecapsulator,
): Promise<Uint8Array> {
  const recipient = await createHybridKemDecapsulator(
    sk,
    createPq,
    createP384Decapsulator,
  );
  try {
    return await recipient.decap(ct);
  } finally {
    recipient.destroy();
  }
}
