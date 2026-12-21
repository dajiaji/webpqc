import { Q } from "./consts.ts";
import { MSG_SIZE, SEED_SIZE } from "./params.ts";
import { assertBytes, byteLengthOf, copyBytes } from "./utils.ts";

// What is checked of a key before either the Web Cryptography API or this
// implementation is given it, so that both reject the same keys.

/**
 * The modulus check of an encapsulation key (FIPS 203, Section 7.2): whether
 * the coefficients of tHat are reduced.
 */
export function checkModulus(pk: Uint8Array, k: number): boolean {
  for (let i = 0; i < 384 * k; i += 3) {
    const d1 = pk[i] | ((pk[i + 1] & 0xF) << 8);
    const d2 = (pk[i + 1] >> 4) | (pk[i + 2] << 4);
    if (d1 >= Q || d2 >= Q) {
      return false;
    }
  }
  return true;
}

/**
 * A copy of a seed given by the caller, after validating its type and
 * length.
 */
export function copySeed(seed: Uint8Array): Uint8Array {
  assertBytes(seed, "seed");
  if (byteLengthOf(seed) !== SEED_SIZE) {
    throw new Error("seed must be 64 bytes in length");
  }
  const copy = copyBytes(seed);
  if (copy.byteLength !== SEED_SIZE) {
    copy.fill(0);
    throw new Error("seed must be 64 bytes in length");
  }
  return copy;
}

/**
 * A copy of the seed of an encapsulation given by the caller, which is the
 * message m of FIPS 203, after validating its type and length. It is to be
 * made before the first await of the call, as the caller may reuse the
 * buffer right after it, and to be erased by who makes it.
 */
export function copyEncapSeed(seed: Uint8Array): Uint8Array {
  assertBytes(seed, "seed");
  if (byteLengthOf(seed) !== MSG_SIZE) {
    throw new Error("seed must be 32 bytes in length");
  }
  const copy = copyBytes(seed);
  // Another thread may have grown its buffer, if it is shared.
  if (copy.byteLength !== MSG_SIZE) {
    copy.fill(0);
    throw new Error("seed must be 32 bytes in length");
  }
  return copy;
}
