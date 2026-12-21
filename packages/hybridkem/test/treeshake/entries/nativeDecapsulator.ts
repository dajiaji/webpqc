// A recipient of MLKEM1024-P384, with the Web Cryptography API only.
import { createMlKem1024P384Decapsulator } from "../../../mod.ts";

export async function decap(
  sk: Uint8Array,
  ct: Uint8Array,
): Promise<Uint8Array> {
  const recipient = await createMlKem1024P384Decapsulator(sk);
  try {
    return await recipient.decap(ct);
  } finally {
    recipient.destroy();
  }
}
