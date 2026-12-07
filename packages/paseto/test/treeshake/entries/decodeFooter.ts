// What chooses the key of a token: its footer.
import { decodeFooter } from "../../../mod.ts";

export function keyOf(token: string): string {
  return new TextDecoder("utf-8").decode(decodeFooter(token));
}
