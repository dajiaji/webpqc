// A recipient of ML-KEM-512, with its fallback.
import { createMlKem512Decapsulator, mlKem512Decap } from "../../../mod.ts";

export async function decap(
  sk: Uint8Array,
  ct: Uint8Array,
): Promise<Uint8Array> {
  const recipient = await createMlKem512Decapsulator(sk, {
    fallback: mlKem512Decap,
  });
  try {
    return await recipient.decap(ct);
  } finally {
    recipient.destroy();
  }
}
