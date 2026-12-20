/**
 * This implementation follows NIST FIPS 205.
 */
import { Keccak, keccakP } from "./deps.ts";

import { ADRS_SIZE } from "./address.ts";
import type { SlhDsaSignHash } from "./hash.ts";

const SHAKE256_RATE = 136;
const KECCAK_STATE_SIZE = 200;

const EMPTY = /* @__PURE__ */ new Uint8Array(0);

// Is the current platform little-endian? Most are.
const isLE: boolean =
  /* @__PURE__ */ (() =>
    new Uint8Array(new Uint32Array([0x11223344]).buffer)[0] === 0x44)();

// In place byte swap of the Keccak state, on a big-endian platform only.
function swap32IfBE(arr: Uint32Array): void {
  if (isLE) return;
  for (let i = 0; i < arr.length; i++) {
    const word = arr[i];
    arr[i] = ((word << 24) & 0xff000000) |
      ((word << 8) & 0xff0000) |
      ((word >>> 8) & 0xff00) |
      ((word >>> 24) & 0xff);
  }
}

/**
 * The hash functions of the parameter sets with SHAKE (FIPS 205, Section
 * 11.1): all of them are SHAKE256.
 */
export class ShakeHash implements SlhDsaSignHash {
  protected _n: number;
  // SHAKE256 for the inputs of any length (reset before each use).
  protected _shake: Keccak = new Keccak(SHAKE256_RATE, 0x1f, 32, true);
  // The Keccak state for the inputs of a single block. See hash().
  protected _state: Uint8Array = new Uint8Array(KECCAK_STATE_SIZE);
  protected _state32: Uint32Array = new Uint32Array(this._state.buffer);
  // PK.seed of the key in use, which every hash starts with.
  protected _pkSeed: Uint8Array = EMPTY;

  constructor(n: number) {
    this._n = n;
  }

  setKey(pkSeed: Uint8Array): void {
    this._pkSeed = pkSeed;
  }

  // SHAKE256 over the concatenation of `head` and `tail`, filling `out`.
  protected _shake256(
    out: Uint8Array,
    head: Uint8Array[],
    tail: Uint8Array[],
  ): void {
    const shake = this._shake;
    shake.reset();
    for (let i = 0; i < head.length; i++) {
      shake.updateUnsafe(head[i]);
    }
    for (let i = 0; i < tail.length; i++) {
      shake.updateUnsafe(tail[i]);
    }
    shake.writeIntoUnsafe(out);
  }

  /**
   * F, H and PRF: the first n octets of SHAKE256(PK.seed || ADRS || input).
   *
   * PK.seed, ADRS and the input are at most 128 octets together, less than
   * the rate of SHAKE256, so this is one permutation, done directly on the
   * state.
   */
  hash(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
    inOff: number,
    inLen: number,
  ): void {
    const n = this._n;
    const state = this._state;
    state.set(this._pkSeed, 0);
    state.set(adrs, n);
    let pos = n + ADRS_SIZE;
    for (let i = 0; i < inLen; i++) {
      state[pos++] = inp[inOff + i];
    }
    state.fill(0, pos);
    // the domain separation of SHAKE, and the padding
    state[pos] = 0x1f;
    state[SHAKE256_RATE - 1] ^= 0x80;
    swap32IfBE(this._state32);
    keccakP(this._state32, 24);
    swap32IfBE(this._state32);
    for (let i = 0; i < n; i++) {
      out[outOff + i] = state[i];
    }
  }

  /** T_l: the first n octets of SHAKE256(PK.seed || ADRS || input). */
  hashLong(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
  ): void {
    const shake = this._shake;
    shake.reset();
    shake.updateUnsafe(this._pkSeed).updateUnsafe(adrs).updateUnsafe(inp);
    shake.writeIntoUnsafe(out.subarray(outOff, outOff + this._n));
  }

  /** H_msg: SHAKE256(R || PK.seed || PK.root || M). */
  hashMessage(
    out: Uint8Array,
    r: Uint8Array,
    pkSeed: Uint8Array,
    pkRoot: Uint8Array,
    msgParts: Uint8Array[],
  ): void {
    this._shake256(out, [r, pkSeed, pkRoot], msgParts);
  }

  /** PRF_msg: SHAKE256(SK.prf || opt_rand || M). */
  prfMessage(
    out: Uint8Array,
    skPrf: Uint8Array,
    optRand: Uint8Array,
    msgParts: Uint8Array[],
  ): void {
    this._shake256(out, [skPrf, optRand], msgParts);
  }

  zero(): void {
    // reset() zeros state and resets flags
    this._shake.reset();
    this._state.fill(0);
    this._pkSeed = EMPTY;
  }
}
