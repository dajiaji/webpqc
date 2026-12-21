// A recipient of ML-KEM-768, with the Web Cryptography API only.
import { createMlKem768Decapsulator } from "../../../mod.ts";

export async function decap(
  sk: Uint8Array,
  ct: Uint8Array,
): Promise<Uint8Array> {
  const recipient = await createMlKem768Decapsulator(sk);
  try {
    return await recipient.decap(ct);
  } finally {
    recipient.destroy();
  }
}
