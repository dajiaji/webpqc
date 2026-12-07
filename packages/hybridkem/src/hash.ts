import { KeccakCore } from "./sha3/keccak.ts";

// The rate of SHAKE256 and of SHA3-256, in octets.
const RATE = 136;

/**
 * The PRG of the hybrid KEMs: SHAKE256 of `seed`, `size` octets in length.
 */
export function expandSeed(seed: Uint8Array, size: number): Uint8Array {
  const h = new KeccakCore(RATE, 0x1f, size, true);
  const out = h.updateUnsafe(seed).writeIntoUnsafe(new Uint8Array(size));
  // The state gives the rest of the output.
  h.reset();
  return out;
}

/**
 * The combiner of the hybrid KEMs for a post-quantum KEM which is C2PRI
 * (draft-irtf-cfrg-hybrid-kems, Section 5.1.3):
 * SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label).
 */
export function combine(
  ssPq: Uint8Array,
  ssT: Uint8Array,
  ctT: Uint8Array,
  ekT: Uint8Array,
  label: string,
): Uint8Array {
  const h = new KeccakCore(RATE, 0x06, 32);
  h.updateUnsafe(ssPq).updateUnsafe(ssT).updateUnsafe(ctT).updateUnsafe(ekT);
  // The label is in ASCII.
  const l = new Uint8Array(label.length);
  for (let i = 0; i < l.length; i++) l[i] = label.charCodeAt(i);
  const out = h.updateUnsafe(l).writeIntoUnsafe(new Uint8Array(32));
  // The state has absorbed the shared secrets of the components.
  h.reset();
  return out;
}
