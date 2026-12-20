/**
 * This implementation follows NIST FIPS 205.
 */
import type { SlhDsaSignHash } from "./hash.ts";
import type { Sha2 } from "./sha2/sha2.ts";
import { Sha2Hash } from "./sha2Hash.ts";
import { Sha2Hash512 } from "./sha2Hash512.ts";

// PRF_msg is a part of neither `Sha2Hash` nor `Sha2Hash512`, so that an
// application which only verifies does not bundle it.

/**
 * PRF_msg of the parameter sets with SHA2 (FIPS 205, Section 11.2): the
 * first octets of HMAC(SK.prf, opt_rand || M) (RFC 2104), which fill `out`,
 * with the hash function `sha`.
 */
function hmac(
  sha: Sha2,
  out: Uint8Array,
  skPrf: Uint8Array,
  optRand: Uint8Array,
  msgParts: Uint8Array[],
): void {
  // The key, which is shorter than a block, with zeros after it, and ipad
  // added.
  const pad = new Uint8Array(sha.blockLen).fill(0x36);
  const inner = new Uint8Array(sha.outputLen);
  try {
    for (let i = 0; i < skPrf.length; i++) {
      pad[i] ^= skPrf[i];
    }
    sha.reset().update(pad).update(optRand);
    for (let i = 0; i < msgParts.length; i++) {
      sha.update(msgParts[i]);
    }
    sha.digestInto(inner);
    // ipad is replaced by opad
    for (let i = 0; i < pad.length; i++) {
      pad[i] ^= 0x36 ^ 0x5c;
    }
    sha.reset().update(pad).update(inner).digestInto(out);
  } finally {
    // both are made from SK.prf
    pad.fill(0);
    inner.fill(0);
  }
}

/**
 * The hash functions of the parameter sets with SHA2 of the security
 * category 1, with PRF_msg, which is HMAC-SHA-256.
 */
export class Sha2SignHash extends Sha2Hash implements SlhDsaSignHash {
  prfMessage(
    out: Uint8Array,
    skPrf: Uint8Array,
    optRand: Uint8Array,
    msgParts: Uint8Array[],
  ): void {
    hmac(this._sha, out, skPrf, optRand, msgParts);
  }
}

/**
 * The hash functions of the parameter sets with SHA2 of the security
 * categories 3 and 5, with PRF_msg, which is HMAC-SHA-512.
 */
export class Sha2SignHash512 extends Sha2Hash512 implements SlhDsaSignHash {
  prfMessage(
    out: Uint8Array,
    skPrf: Uint8Array,
    optRand: Uint8Array,
    msgParts: Uint8Array[],
  ): void {
    hmac(this._sha, out, skPrf, optRand, msgParts);
  }
}
