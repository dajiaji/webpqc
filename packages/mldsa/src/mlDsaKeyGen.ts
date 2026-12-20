/**
 * This implementation follows NIST FIPS 204 and the structure of the reference
 * implementation at https://github.com/pq-crystals/dilithium (public domain /
 * Apache-2.0).
 */
import { D, N, Q } from "./consts.ts";
import { MlDsaError } from "./errors.ts";
import type { MlDsaCreateOptions } from "./interfaces.ts";
import {
  MlDsaBase,
  RHO_PRIME_SIZE,
  SEED_SIZE,
  SHAKE256_RATE,
  T0_POLY_SIZE,
  T1_BITS,
  T1_POLY_SIZE,
  TR_SIZE,
} from "./mlDsaBase.ts";
import { generateNativeKeyPair, nativeSubtle } from "./native.ts";
import type { MlDsaParams } from "./params.ts";
import {
  bitPack,
  invNtt,
  matrixRowMul,
  newPolyVec,
  ntt,
  type Poly,
  reduce,
  simpleBitPack,
  zeroPolyVec,
} from "./poly.ts";
import {
  assertBytes,
  byteLengthOf,
  copyBytes,
  getCrypto,
  ownOption,
} from "./utils.ts";

/**
 * A private key as a signer holds it: what skDecode (FIPS 204, Algorithm 25)
 * gives, with s1, s2 and t0 in the NTT domain, and the matrix A which is
 * expanded from rho.
 */
export interface SigningKey {
  /** The matrix A, in the NTT domain. */
  a: Poly[][];
  /** K. */
  key: Uint8Array;
  /** tr = H(pk, 64). */
  tr: Uint8Array;
  /** s1, in the NTT domain. */
  s1: Poly[];
  /** s2, in the NTT domain. */
  s2: Poly[];
  /** t0, in the NTT domain. */
  t0: Poly[];
}

// What ML-DSA.KeyGen_internal derives from a seed, before the private key is
// encoded: s1, s2 and t0 are not in the NTT domain, and s1Hat is NTT(s1).
interface KeyParts {
  pk: Uint8Array;
  a: Poly[][];
  key: Uint8Array;
  tr: Uint8Array;
  s1: Poly[];
  s1Hat: Poly[];
  s2: Poly[];
  t0: Poly[];
}

// Erases what of the parts is secret.
function zeroKeyParts(p: KeyParts): void {
  p.key.fill(0);
  zeroPolyVec(p.s1);
  zeroPolyVec(p.s1Hat);
  zeroPolyVec(p.s2);
  zeroPolyVec(p.t0);
}

/**
 * The part of key generation which a signer of a seed needs as well: what
 * ML-DSA.KeyGen_internal derives from the seed, before it is encoded.
 *
 * It is a class of its own, and not a part of MlDsaKeyGen, so that an
 * application which only signs does not bundle the encoding of a key pair.
 * See signingKeyOf().
 */
class MlDsaKeyExpander extends MlDsaBase {
  /**
   * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6) up to the encoding of the
   * private key. The caller erases the parts which it does not return: see
   * zeroKeyParts().
   *
   * @param xi A 32-octet seed.
   * @internal
   */
  _expand(xi: Uint8Array): KeyParts {
    const k = this._k;
    const l = this._l;
    const seeds = new Uint8Array(2 * SEED_SIZE + RHO_PRIME_SIZE);
    const key = new Uint8Array(SEED_SIZE);
    const tr = new Uint8Array(TR_SIZE);
    const s1 = newPolyVec(l);
    const s1Hat = newPolyVec(l);
    const s2 = newPolyVec(k);
    const t0 = newPolyVec(k);
    const t = new Int32Array(N);
    const parts: KeyParts = {
      pk: new Uint8Array(this._pkSize),
      a: [],
      key,
      tr,
      s1,
      s1Hat,
      s2,
      t0,
    };
    try {
      this._h(seeds, xi, Uint8Array.of(k, l));
      const rho = seeds.subarray(0, SEED_SIZE);
      const rhoPrime = seeds.subarray(SEED_SIZE, SEED_SIZE + RHO_PRIME_SIZE);
      key.set(seeds.subarray(SEED_SIZE + RHO_PRIME_SIZE));

      const a = parts.a = this._expandA(rho);
      for (let i = 0; i < l; i++) {
        this._rejBoundedPoly(s1[i], rhoPrime, i);
        s1Hat[i].set(s1[i]);
        ntt(s1Hat[i]);
      }
      for (let i = 0; i < k; i++) {
        this._rejBoundedPoly(s2[i], rhoPrime, l + i);
      }

      const pk = parts.pk;
      pk.set(rho, 0);
      const t1 = new Int32Array(N);
      for (let i = 0; i < k; i++) {
        // t = NTT^-1(A * NTT(s1)) + s2
        matrixRowMul(t, a[i], s1Hat);
        reduce(t);
        invNtt(t);
        for (let j = 0; j < N; j++) {
          let v = t[j] + s2[i][j];
          v += (v >> 31) & Q;
          // Power2Round
          const hi = (v + (1 << (D - 1)) - 1) >> D;
          t1[j] = hi;
          t0[i][j] = v - (hi << D);
        }
        simpleBitPack(pk, SEED_SIZE + i * T1_POLY_SIZE, t1, T1_BITS);
      }
      this._h(tr, pk);
      return parts;
    } catch (e: unknown) {
      zeroKeyParts(parts);
      throw e;
    } finally {
      seeds.fill(0);
      t.fill(0);
      this._zeroHashes();
    }
  }

  // RejBoundedPoly (FIPS 204, Algorithm 31)
  private _rejBoundedPoly(
    out: Poly,
    rhoPrime: Uint8Array,
    nonce: number,
  ): void {
    const buf = this._block256;
    const eta = this._eta;
    this._nonceBuf[0] = nonce & 0xFF;
    this._nonceBuf[1] = nonce >> 8;
    this._shake256.reset();
    this._shake256.updateUnsafe(rhoPrime).updateUnsafe(this._nonceBuf);
    let ctr = 0;
    while (ctr < N) {
      this._shake256.writeIntoUnsafe(buf);
      for (let pos = 0; pos < SHAKE256_RATE && ctr < N; pos++) {
        let t0 = buf[pos] & 0x0F;
        let t1 = buf[pos] >> 4;
        if (eta === 2) {
          if (t0 < 15) {
            t0 -= ((205 * t0) >>> 10) * 5; // t0 mod 5
            out[ctr++] = 2 - t0;
          }
          if (t1 < 15 && ctr < N) {
            t1 -= ((205 * t1) >>> 10) * 5;
            out[ctr++] = 2 - t1;
          }
        } else {
          if (t0 < 9) {
            out[ctr++] = 4 - t0;
          }
          if (t1 < 9 && ctr < N) {
            out[ctr++] = 4 - t1;
          }
        }
      }
    }
  }
}

/**
 * Key generation of ML-DSA.
 *
 * It is a module of its own, and not a part of the signer, so that an
 * application which only generates key pairs does not bundle signing. A
 * signer of a private key which is a seed expands it with signingKeyOf().
 */
class MlDsaKeyGen extends MlDsaKeyExpander {
  /**
   * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6).
   *
   * @param xi A 32-octet seed.
   * @returns A keypair [publicKey, privateKey].
   * @internal
   */
  _keyGenInternal(xi: Uint8Array): [Uint8Array, Uint8Array] {
    const k = this._k;
    const l = this._l;
    const p = this._expand(xi);
    try {
      // skEncode (FIPS 204, Algorithm 24)
      const sk = new Uint8Array(this._skSize);
      let off = 0;
      sk.set(p.pk.subarray(0, SEED_SIZE), off); // rho
      off += SEED_SIZE;
      sk.set(p.key, off);
      off += SEED_SIZE;
      sk.set(p.tr, off);
      off += TR_SIZE;
      for (let i = 0; i < l; i++) {
        bitPack(sk, off, p.s1[i], this._etaBits, this._eta);
        off += this._etaPolySize;
      }
      for (let i = 0; i < k; i++) {
        bitPack(sk, off, p.s2[i], this._etaBits, this._eta);
        off += this._etaPolySize;
      }
      for (let i = 0; i < k; i++) {
        bitPack(sk, off, p.t0[i], D, 1 << (D - 1));
        off += T0_POLY_SIZE;
      }
      return [p.pk, sk];
    } finally {
      zeroKeyParts(p);
    }
  }
}

/**
 * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6).
 *
 * @param xi A 32-octet seed.
 * @returns A keypair [publicKey, privateKey], whose private key is in the
 * expanded form of FIPS 204.
 */
export function keyGenInternal(
  params: MlDsaParams,
  xi: Uint8Array,
): [Uint8Array, Uint8Array] {
  return new MlDsaKeyGen(params)._keyGenInternal(xi);
}

/**
 * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6) for a signer: the private
 * key of a seed as a signer holds it, and not encoded. The caller owns it,
 * and erases it.
 *
 * It is what decoding the private key of keyGenInternal() gives, without
 * encoding it and decoding it again, and without expanding the matrix A a
 * second time, which is most of what decoding takes.
 *
 * @param xi A 32-octet seed.
 */
export function signingKeyOf(params: MlDsaParams, xi: Uint8Array): SigningKey {
  const p = new MlDsaKeyExpander(params)._expand(xi);
  for (let i = 0; i < params.k; i++) {
    ntt(p.s2[i]);
    ntt(p.t0[i]);
  }
  zeroPolyVec(p.s1);
  return { a: p.a, key: p.key, tr: p.tr, s1: p.s1Hat, s2: p.s2, t0: p.t0 };
}

/**
 * Generates a keypair [publicKey, privateKey], whose private key is a
 * 32-octet seed: in the Web Cryptography API if it is delegated to and can,
 * and here otherwise.
 * @internal
 */
export async function generateKeyPair(
  params: MlDsaParams,
  opts?: MlDsaCreateOptions,
): Promise<[Uint8Array, Uint8Array]> {
  let xi: Uint8Array | undefined;
  try {
    const native = await generateNativeKeyPair(
      nativeSubtle(ownOption(opts, "useWebCrypto")),
      params.name,
      SEED_SIZE + params.k * T1_POLY_SIZE,
      SEED_SIZE,
    );
    if (native !== undefined) return native;
    xi = new Uint8Array(SEED_SIZE);
    getCrypto().getRandomValues(xi);
    const [pk, expanded] = keyGenInternal(params, xi);
    expanded.fill(0);
    return [pk, xi];
  } catch (e: unknown) {
    xi?.fill(0);
    throw new MlDsaError(e);
  }
}

/**
 * Derives a keypair [publicKey, privateKey] from a 32-octet seed, which is
 * the private key itself.
 * @internal
 */
// deno-lint-ignore require-await
export async function deriveKeyPair(
  params: MlDsaParams,
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  let xi: Uint8Array | undefined;
  try {
    // The public key is derived from the copy which is returned as the
    // private key, so that they belong together whatever happens to the
    // seed meanwhile.
    xi = copySeed(seed);
    const [pk, expanded] = keyGenInternal(params, xi);
    expanded.fill(0);
    return [pk, xi];
  } catch (e: unknown) {
    xi?.fill(0);
    throw new MlDsaError(e);
  }
}

/**
 * Expands a 32-octet seed to the private key in the expanded form of
 * FIPS 204.
 * @internal
 */
// deno-lint-ignore require-await
export async function expandPrivateKey(
  params: MlDsaParams,
  seed: Uint8Array,
): Promise<Uint8Array> {
  let xi: Uint8Array | undefined;
  try {
    xi = copySeed(seed);
    return keyGenInternal(params, xi)[1];
  } catch (e: unknown) {
    throw new MlDsaError(e);
  } finally {
    xi?.fill(0);
  }
}

// A copy of a seed given by the caller, after validating its type and
// length.
function copySeed(seed: Uint8Array): Uint8Array {
  assertBytes(seed, "seed");
  // before copying, so that nothing is allocated for an input of another
  // size
  if (byteLengthOf(seed) !== SEED_SIZE) {
    throw new Error("seed must be 32 bytes in length");
  }
  const xi = copyBytes(seed);
  if (xi.byteLength !== SEED_SIZE) {
    xi.fill(0);
    throw new Error("seed must be 32 bytes in length");
  }
  return xi;
}
