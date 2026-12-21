// The private key in the expanded form, which is the TypeScript
// implementation on every runtime.
import { expandMlKem768PrivateKey } from "../../../mod.ts";

export function expand(seed: Uint8Array): Promise<Uint8Array> {
  return expandMlKem768PrivateKey(seed);
}
