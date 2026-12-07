// What makes a key of "v6.local" out of octets, and nothing which takes it.
import { encodeV6LocalKey } from "../../../mod.ts";

export function keyOf(octets: Uint8Array): string {
  return encodeV6LocalKey(octets);
}
