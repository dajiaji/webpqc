/**
 * This implementation follows NIST FIPS 205.
 */
import { ADRSC_SIZE, compressAddress, Sha2Hash } from "./sha2Hash.ts";
import { Sha2, writeWords } from "./sha2/sha2.ts";
import { SHA512_IV, SHA512_W_SIZE, sha512Compress } from "./sha2/sha512.ts";

/**
 * The hash functions of the parameter sets with SHA2 of the security
 * categories 3 and 5 (FIPS 205, Section 11.2.2): F and PRF are SHA-256, as
 * of the security category 1, and all the others are SHA-512.
 */
export class Sha2Hash512 extends Sha2Hash {
  // SHA-512 for H, which hashes one block after the one of PK.seed: the
  // state of a hash, the message schedule, and the block. The state after
  // the block of PK.seed is `_shaMid`.
  protected _st512: Int32Array = new Int32Array(16);
  protected _w512: Int32Array = new Int32Array(SHA512_W_SIZE);
  protected _block512: Uint8Array = new Uint8Array(128);

  constructor(n: number) {
    super(n, new Sha2(SHA512_IV, sha512Compress, SHA512_W_SIZE));
    this._shaMid = new Int32Array(16);
  }

  override setKey(pkSeed: Uint8Array): void {
    super.setKey(pkSeed);
    const block = this._block512;
    block.fill(0);
    block.set(pkSeed);
    sha512Compress(this._shaMid, SHA512_IV, this._w512, block, 0);
  }

  /**
   * F and PRF, for an input of n octets: see `Sha2Hash`. H, for an input of
   * 2n octets: the first n octets of
   * SHA-512(PK.seed || toByte(0, 128 - n) || ADRSc || input).
   *
   * ADRSc and the input of H are at most 86 octets together, which are one
   * block with the padding of SHA-512, so this is one compression from the
   * state which setKey() left.
   */
  override hash(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
    inOff: number,
    inLen: number,
  ): void {
    if (inLen === this._n) {
      super.hash(out, outOff, adrs, inp, inOff, inLen);
      return;
    }
    const block = this._block512;
    compressAddress(block, adrs);
    let pos = ADRSC_SIZE;
    for (let i = 0; i < inLen; i++) {
      block[pos++] = inp[inOff + i];
    }
    // The padding: the bit 1, zeros, and the length in bits of what is
    // hashed with the block of PK.seed, which is less than 2^16.
    block[pos++] = 0x80;
    while (pos < 126) {
      block[pos++] = 0;
    }
    const bits = (128 + ADRSC_SIZE + inLen) << 3;
    block[126] = bits >>> 8;
    block[127] = bits;
    const st = this._st512;
    sha512Compress(st, this._shaMid, this._w512, block, 0);
    writeWords(out, outOff, st, this._n);
  }

  override zero(): void {
    super.zero();
    this._st512.fill(0);
    this._w512.fill(0);
    this._block512.fill(0);
  }
}
