// A recipient of MLKEM1024-P384, with its components as the fallback.
import {
  type CreateKemDecapsulator,
  createMlKem1024P384Decapsulator,
  createP384Decapsulator,
  hybridKemDecap,
} from "../../../mod.ts";

export async function decap(
  sk: Uint8Array,
  ct: Uint8Array,
  createPq: CreateKemDecapsulator,
): Promise<Uint8Array> {
  const recipient = await createMlKem1024P384Decapsulator(sk, {
    fallback: hybridKemDecap(createPq, createP384Decapsulator),
  });
  try {
    return await recipient.decap(ct);
  } finally {
    recipient.destroy();
  }
}
