/**
 * A hash function of SHA-2 (NIST FIPS 180-4) for an input of any length,
 * which is given in parts: SHA-256 or SHA-512, by the initial hash value and
 * the compression function which it is created with. See `sha256.ts` and
 * `sha512.ts`.
 *
 * It is minimal, as the Keccak sponge of this package is: nothing is
 * validated. The caller must pass Uint8Array instances.
 */
import { byteLengthOf } from "../utils.ts";

/** A compression function: see `sha256Compress` and `sha512Compress`. */
export type Sha2Compress = (
  out: Int32Array,
  init: Int32Array,
  w: Int32Array,
  block: Uint8Array,
  off: number,
) => void;

export class Sha2 {
  /** The size of a block in octets: 64 for SHA-256, and 128 for SHA-512. */
  readonly blockLen: number;
  /** The size of the hash value in octets. */
  readonly outputLen: number;
  /** The state, which update() changes a block at a time. */
  readonly state: Int32Array;
  protected _iv: Int32Array;
  protected _compress: Sha2Compress;
  protected _w: Int32Array;
  // The octets which do not make a block yet.
  protected _buf: Uint8Array;
  protected _pos = 0;
  // The number of the octets which were hashed, and are in the state.
  protected _len = 0;

  /**
   * @param iv The initial hash value: 8 words for SHA-256, and 16 words for
   *   SHA-512.
   * @param wSize The number of the words which `compress` works on.
   */
  constructor(iv: Int32Array, compress: Sha2Compress, wSize: number) {
    // A word of the state is 32 bits of SHA-256, and a half of 64 bits of
    // SHA-512, whose block is twice as large as the hash value.
    this.outputLen = iv.length * 4;
    this.blockLen = iv.length * 8;
    this._iv = iv;
    this._compress = compress;
    this.state = new Int32Array(iv.length);
    this._w = new Int32Array(wSize);
    this._buf = new Uint8Array(this.blockLen);
  }

  /**
   * Starts another hash value: from the beginning or, with `state`, from
   * the state which update() had left after a number of whole blocks,
   * `len` octets.
   */
  reset(state: Int32Array = this._iv, len = 0): this {
    this.state.set(state);
    this._pos = 0;
    this._len = len;
    return this;
  }

  /**
   * Hashes all the octets which `data` has, whatever length a subclass of
   * Uint8Array reports: a message which is verified is not a copy.
   */
  update(data: Uint8Array): this {
    const blockLen = this.blockLen;
    const buf = this._buf;
    const state = this.state;
    const len = byteLengthOf(data);
    let pos = 0;
    while (pos < len) {
      if (this._pos === 0 && len - pos >= blockLen) {
        // a whole block, which is not copied
        this._compress(state, state, this._w, data, pos);
        pos += blockLen;
        this._len += blockLen;
        continue;
      }
      const take = Math.min(blockLen - this._pos, len - pos);
      for (let i = 0; i < take; i++) {
        buf[this._pos++] = data[pos++];
      }
      if (this._pos === blockLen) {
        this._compress(state, state, this._w, buf, 0);
        this._pos = 0;
        this._len += blockLen;
      }
    }
    return this;
  }

  /**
   * Writes the hash value to `out`: the first octets of it, if `out` is
   * shorter. reset() must be called before another input is hashed.
   */
  digestInto(out: Uint8Array): void {
    const blockLen = this.blockLen;
    const buf = this._buf;
    const state = this.state;
    const len = this._len + this._pos;
    // The padding (FIPS 180-4, Section 5.1): the bit 1, zeros, and the
    // length of the input in bits, which is 8 octets of SHA-256 and 16 of
    // SHA-512, at the end of a block.
    let pos = this._pos;
    buf[pos++] = 0x80;
    if (pos > blockLen - (blockLen >> 3)) {
      buf.fill(0, pos);
      this._compress(state, state, this._w, buf, 0);
      pos = 0;
    }
    buf.fill(0, pos);
    // The length in bits is less than 2^56: the upper octets stay zero.
    const hi = Math.floor(len / 0x20000000);
    const lo = len << 3;
    buf[blockLen - 8] = hi >>> 24;
    buf[blockLen - 7] = hi >>> 16;
    buf[blockLen - 6] = hi >>> 8;
    buf[blockLen - 5] = hi;
    buf[blockLen - 4] = lo >>> 24;
    buf[blockLen - 3] = lo >>> 16;
    buf[blockLen - 2] = lo >>> 8;
    buf[blockLen - 1] = lo;
    this._compress(state, state, this._w, buf, 0);
    writeWords(out, 0, state, Math.min(out.length, this.outputLen));
  }

  /** Wipes what hashing left behind. */
  zero(): void {
    this.state.fill(0);
    this._w.fill(0);
    this._buf.fill(0);
    this._pos = 0;
    this._len = 0;
  }
}

/**
 * Writes the first `len` octets of the words, which are big-endian, at
 * `off` of `out`.
 */
export function writeWords(
  out: Uint8Array,
  off: number,
  words: Int32Array,
  len: number,
): void {
  for (let i = 0; i < len; i++) {
    out[off + i] = words[i >> 2] >>> (24 - ((i & 3) << 3));
  }
}
