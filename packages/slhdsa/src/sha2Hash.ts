/**
 * This implementation follows NIST FIPS 205.
 */
import type { SlhDsaHash } from "./hash.ts";
import { Sha2, writeWords } from "./sha2/sha2.ts";
import { SHA256_IV, SHA256_W_SIZE, sha256Compress } from "./sha2/sha256.ts";

/** The size of a compressed address ADRSc in octets. */
export const ADRSC_SIZE = 22;

/**
 * Compresses an address, which the hash functions with SHA2 take in place
 * of the address itself (FIPS 205, Section 11.2): the least significant
 * octet of the layer address, the eight least significant octets of the
 * tree address, the least significant octet of the type, and the rest as it
 * is. It is written at the start of `out`.
 */
export function compressAddress(out: Uint8Array, adrs: Uint8Array): void {
  out[0] = adrs[3];
  for (let i = 0; i < 8; i++) {
    out[1 + i] = adrs[8 + i];
  }
  for (let i = 0; i < 13; i++) {
    out[9 + i] = adrs[19 + i];
  }
}

/**
 * The hash functions of the parameter sets with SHA2 of the security
 * category 1 (FIPS 205, Section 11.2.1): all of them are SHA-256.
 *
 * `Sha2Hash512` makes the ones of the security categories 3 and 5 of it,
 * where only F and PRF are SHA-256.
 */
export class Sha2Hash implements SlhDsaHash {
  protected _n: number;
  // SHA-256 for F, H and PRF, which hash one block after the one of
  // PK.seed: the state after that block, which is the same for every hash
  // with a key, the state of a hash, the message schedule, and the block.
  protected _mid: Int32Array = new Int32Array(8);
  protected _st: Int32Array = new Int32Array(8);
  protected _w: Int32Array = new Int32Array(SHA256_W_SIZE);
  protected _block: Uint8Array = new Uint8Array(64);
  // The hash function for the inputs of any length, T_l, H_msg and PRF_msg
  // (reset before each use), and its state after its block of PK.seed.
  protected _sha: Sha2;
  protected _shaMid: Int32Array = this._mid;
  protected _adrsC: Uint8Array = new Uint8Array(ADRSC_SIZE);
  // The hash value which H_msg expands, and the counter of MGF1.
  protected _digest: Uint8Array;
  protected _counter: Uint8Array = new Uint8Array(4);

  constructor(
    n: number,
    sha: Sha2 = new Sha2(SHA256_IV, sha256Compress, SHA256_W_SIZE),
  ) {
    this._n = n;
    this._sha = sha;
    this._digest = new Uint8Array(sha.outputLen);
  }

  /**
   * Hashes the block which every hash with the key starts with: PK.seed
   * with zeros after it, so that the hash function needs to hash it only
   * once for a key.
   */
  setKey(pkSeed: Uint8Array): void {
    const block = this._block;
    block.fill(0);
    block.set(pkSeed);
    sha256Compress(this._mid, SHA256_IV, this._w, block, 0);
  }

  /**
   * F, H and PRF: the first n octets of
   * SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || input).
   *
   * ADRSc and the input are at most 54 octets together, which are one
   * block with the padding of SHA-256, so this is one compression from the
   * state which setKey() left.
   */
  hash(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
    inOff: number,
    inLen: number,
  ): void {
    const block = this._block;
    compressAddress(block, adrs);
    let pos = ADRSC_SIZE;
    for (let i = 0; i < inLen; i++) {
      block[pos++] = inp[inOff + i];
    }
    // The padding: the bit 1, zeros, and the length in bits of what is
    // hashed with the block of PK.seed, which is less than 2^16.
    block[pos++] = 0x80;
    while (pos < 62) {
      block[pos++] = 0;
    }
    const bits = (64 + ADRSC_SIZE + inLen) << 3;
    block[62] = bits >>> 8;
    block[63] = bits;
    const st = this._st;
    sha256Compress(st, this._mid, this._w, block, 0);
    writeWords(out, outOff, st, this._n);
  }

  /**
   * T_l: the first n octets of the hash value of
   * PK.seed || toByte(0, 64 - n) || ADRSc || input, hashed with SHA-256.
   */
  hashLong(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
  ): void {
    const sha = this._sha;
    const adrsC = this._adrsC;
    compressAddress(adrsC, adrs);
    sha.reset(this._shaMid, sha.blockLen).update(adrsC).update(inp);
    sha.digestInto(out.subarray(outOff, outOff + this._n));
  }

  /**
   * H_msg: MGF1(R || PK.seed || Hash(R || PK.seed || PK.root || M), m),
   * where Hash, also the one of MGF1, is SHA-256.
   */
  hashMessage(
    out: Uint8Array,
    r: Uint8Array,
    pkSeed: Uint8Array,
    pkRoot: Uint8Array,
    msgParts: Uint8Array[],
  ): void {
    const sha = this._sha;
    const digest = this._digest;
    const counter = this._counter;
    sha.reset().update(r).update(pkSeed).update(pkRoot);
    for (let i = 0; i < msgParts.length; i++) {
      sha.update(msgParts[i]);
    }
    sha.digestInto(digest);
    // MGF1 (RFC 8017, Appendix B.2.1): the hash values of the seed with a
    // counter of four octets, one after another. Two of them are enough
    // for any parameter set.
    const size = sha.outputLen;
    for (let pos = 0, c = 0; pos < out.length; pos += size, c++) {
      counter[3] = c;
      sha.reset().update(r).update(pkSeed).update(digest).update(counter);
      sha.digestInto(out.subarray(pos, pos + size));
    }
  }

  zero(): void {
    this._mid.fill(0);
    this._st.fill(0);
    this._w.fill(0);
    this._block.fill(0);
    this._sha.zero();
    this._shaMid.fill(0);
    this._adrsC.fill(0);
    this._digest.fill(0);
    this._counter.fill(0);
  }
}
