// A hash function only.
import { sha3_256 } from "../../../mod.ts";

export function hash(data: Uint8Array): Uint8Array {
  return sha3_256(data);
}
