import { checkModulus, copyEncapSeed } from "./checks.ts";
import { MlKemError } from "./errors.ts";
import type {
  MlKemEncapOptions,
  MlKemEncapsulatorInterface,
} from "./interfaces.ts";
import {
  baseOf,
  type EncapKey,
  type MlKemBase,
  newEncapKey,
} from "./mlKemBase.ts";
import {
  ctSizeOf,
  type MlKemEncapParams,
  MSG_SIZE,
  pkSizeOf,
} from "./params.ts";
import {
  add,
  addMsg,
  cbd2,
  multiply,
  ntt,
  nttInverse,
  polyFromBytes,
  reduce,
} from "./poly.ts";
import {
  assertBytes,
  byteLengthOf,
  copyBytes,
  getCrypto,
  ownOption,
} from "./utils.ts";

/**
 * Decodes an encapsulation key into `key`. The caller must have checked its
 * length and its modulus, and must call `b._zero()` afterwards.
 */
export function decodeEncapKey(
  b: MlKemBase,
  key: EncapKey,
  pk: Uint8Array,
): void {
  const k = key.tHat.length;
  for (let i = 0; i < k; i++) {
    polyFromBytes(key.tHat[i], pk, i * 384);
  }
  b._sampleMatrix(key.aT, pk.subarray(384 * k), true);
  b._h(key.h, pk);
}

/**
 * K-PKE.Encrypt (FIPS 203, Algorithm 14) of the message m with the
 * randomness r, into `ct`. The caller must call `b._zero()` afterwards.
 */
export function kPkeEncrypt(
  p: MlKemEncapParams,
  b: MlKemBase,
  key: EncapKey,
  m: Uint8Array,
  r: Uint8Array,
  ct: Uint8Array,
): void {
  const k = p.k;
  // y, e1 and e2
  const y = b._noise;
  for (let i = 0; i < k; i++) {
    p.cbd1(y[i], b._prf(b._bufPrf1, r, i));
    reduce(ntt(y[i]));
  }
  for (let i = k; i <= 2 * k; i++) {
    cbd2(y[i], b._prf(b._bufPrf2, r, i));
  }
  // u = NTT^-1(A^T * yHat) + e1
  const u = b._u;
  for (let i = 0; i < k; i++) {
    nttInverse(multiply(u[i], key.aT[i], y));
    reduce(add(u[i], y[k + i]));
  }
  // v = NTT^-1(tHat^T * yHat) + e2 + mu
  const v = b._v;
  nttInverse(multiply(v, key.tHat, y));
  add(v, y[2 * k]);
  addMsg(v, m);
  reduce(v);
  const uSize = 32 * p.du * k;
  p.compressU(ct.subarray(0, uSize), u);
  p.compressV(ct.subarray(uSize), v);
}

/**
 * ML-KEM.Encaps_internal (FIPS 203, Algorithm 17) with the message m, which
 * belongs to the caller: [ciphertext, sharedSecret]. The caller must call
 * `b._zero()` afterwards.
 */
export function encapsInternal(
  p: MlKemEncapParams,
  b: MlKemBase,
  key: EncapKey,
  m: Uint8Array,
): [Uint8Array, Uint8Array] {
  const [ss, r] = b._g(m, key.h);
  const ct = new Uint8Array(ctSizeOf(p));
  kPkeEncrypt(p, b, key, m, r, ct);
  return [ct, ss.slice()];
}

/**
 * Encapsulation of ML-KEM in TypeScript, with the public key which the
 * instance holds.
 */
export class MlKemEncapsulator implements MlKemEncapsulatorInterface {
  #params: MlKemEncapParams;
  #api: Crypto;
  // The public key, decoded.
  #key: EncapKey;

  private constructor(params: MlKemEncapParams, api: Crypto, key: EncapKey) {
    this.#params = params;
    this.#api = api;
    this.#key = key;
  }

  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  // deno-lint-ignore require-await
  async encap(opts?: MlKemEncapOptions): Promise<[Uint8Array, Uint8Array]> {
    let m: Uint8Array | undefined;
    try {
      const seed = ownOption(opts, "seed");
      if (seed === undefined) {
        m = new Uint8Array(MSG_SIZE);
        this.#api.getRandomValues(m);
      } else {
        m = copyEncapSeed(seed);
      }
      const b = baseOf(this.#params);
      try {
        return encapsInternal(this.#params, b, this.#key, m);
      } finally {
        b._zero();
      }
    } catch (e: unknown) {
      throw new MlKemError(e);
    } finally {
      // m determines the shared secret
      m?.fill(0);
    }
  }

  /**
   * Creates an encapsulator which holds a public key.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _create(
    params: MlKemEncapParams,
    pk: Uint8Array,
  ): Promise<MlKemEncapsulator> {
    try {
      assertBytes(pk, "pk");
      if (byteLengthOf(pk) !== pkSizeOf(params)) {
        throw new Error("invalid encapsulation key");
      }
      // The key is read only once, here: see copyBytes().
      const copy = copyBytes(pk);
      // Another thread may have grown its buffer, if it is shared.
      if (
        copy.byteLength !== pkSizeOf(params) || !checkModulus(copy, params.k)
      ) {
        throw new Error("invalid encapsulation key");
      }
      const key = newEncapKey(params.k);
      const b = baseOf(params);
      try {
        decodeEncapKey(b, key, copy);
      } finally {
        b._zero();
      }
      return new MlKemEncapsulator(params, getCrypto(), key);
    } catch (e: unknown) {
      throw new MlKemError(e);
    }
  }
}
