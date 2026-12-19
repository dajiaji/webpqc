import * as cose from "./cose.js";
import * as mldsa from "./mldsa.js";
import { exercise } from "./smoke.js";

export function run() {
  return exercise(cose, mldsa);
}
