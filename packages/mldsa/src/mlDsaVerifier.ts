/**
 * This implementation follows NIST FIPS 204 and the structure of the reference
 * implementation at https://github.com/pq-crystals/dilithium (public domain /
 * Apache-2.0).
 */
import { D, N, Q } from "./consts.ts";
import { MlDsaError } from "./errors.ts";
import type {
  MlDsaCreateOptions,
  MlDsaVerifierInterface,
  MlDsaVerifyOptions,
} from "./interfaces.ts";
import {
  MlDsaBase,
  MU_SIZE,
  SEED_SIZE,
  T1_BITS,
  T1_POLY_SIZE,
  TR_SIZE,
} from "./mlDsaBase.ts";
import { importNativeKey, nativeParams, nativeSubtle } from "./native.ts";
import type { MlDsaParams } from "./params.ts";
import {
  bitUnpack,
  exceeds,
  invNtt,
  matrixRowMul,
  montgomeryMul,
  newPolyVec,
  ntt,
  type Poly,
  reduce,
  simpleBitPack,
  simpleBitUnpack,
  useHint,
} from "./poly.ts";
import { assertBytes, byteLengthOf, copyBytes, ownOption } from "./utils.ts";

/**
 * Verification of ML-DSA.
 *
 * An instance holds a public key, which verifies any number of signatures.
 * Use one of the factory functions to create a verifier:
 * `createMlDsa44Verifier`, `createMlDsa65Verifier` or `createMlDsa87Verifier`.
 * They return a handle of an instance, and not the instance itself: see
 * `MlDsaVerifierHandle`.
 */
export class MlDsaVerifier extends MlDsaBase implements MlDsaVerifierInterface {
  // The public key which the instance holds, decoded (FIPS 204, Algorithm
  // 23), with what verification derives from it each time: the matrix A,
  // tr = H(pk, 64) and NTT(t1 * 2^d).
  protected _a: Poly[][] = [];
  protected _tr: Uint8Array = new Uint8Array(TR_SIZE);
  protected _t1: Poly[] = [];
  // The public key as it was given, as long as it is not decoded: see
  // _decodeKey().
  protected _pk: Uint8Array | undefined;
  // The key in the Web Cryptography API, if delegated to.
  protected _native: { subtle: SubtleCrypto; key: CryptoKey } | undefined;
  // Set once a non-empty context has failed natively (e.g. Deno 2.9).
  protected _nativeNoContext = false;

  /** Verifies a signature: resolves to true if the signature is valid. */
  async verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: MlDsaVerifyOptions,
  ): Promise<boolean> {
    const mu = new Uint8Array(MU_SIZE);
    try {
      // The option is read first. A getter of it is code of the caller,
      // which must not run between the validation of the arguments and
      // their use: it could detach the message, which would be verified as
      // an empty one. Nothing below runs code of the caller.
      const context = ownOption(opts, "context");
      assertBytes(sig, "sig");
      assertBytes(msg, "msg");
      const ctx = this._checkContext(context);
      // FIPS 204, Section 3.6.2: a signature of an incorrect length is
      // rejected, before hashing the message.
      if (byteLengthOf(sig) !== this._sigSize) {
        return false;
      }
      // The signature is decoded from a copy, which has the length validated
      // above and does not change meanwhile: see copyBytes().
      const copy = copyBytes(sig);
      // A native false is checked again: Deno 2.9 rejects every signature
      // with a non-empty context.
      let native: boolean | undefined;
      if (
        this._native !== undefined &&
        !(ctx.byteLength > 0 && this._nativeNoContext)
      ) {
        // Copied before await, for the fallback.
        msg = copyBytes(msg);
        native = await this._nativeVerify(this._native, copy, msg, ctx);
        if (native === true) return true;
      }
      this._decodeKey();
      this._computeMu(mu, this._tr, msg, ctx);
      const result = this._verifyMu(mu, copy);
      if (native === false && result) {
        if (ctx.byteLength > 0) {
          this._nativeNoContext = true;
        } else {
          this._native = undefined;
        }
      }
      return result;
    } catch (e: unknown) {
      throw new MlDsaError(e);
    } finally {
      // do not leave message-derived data behind, also on an early rejection
      mu.fill(0);
      this._zeroHashes();
    }
  }

  /** Returns undefined on failure. */
  private async _nativeVerify(
    native: { subtle: SubtleCrypto; key: CryptoKey },
    sig: Uint8Array,
    msg: Uint8Array,
    ctx: Uint8Array,
  ): Promise<boolean | undefined> {
    try {
      return await native.subtle.verify(
        nativeParams(this._name, ctx),
        native.key,
        sig as Uint8Array<ArrayBuffer>,
        msg as Uint8Array<ArrayBuffer>,
      );
    } catch {
      if (ctx.byteLength > 0) {
        this._nativeNoContext = true;
      } else {
        this._native = undefined;
      }
      return undefined;
    }
  }

  /**
   * Creates a verifier which holds a public key.
   * @internal
   */
  static async _create(
    params: MlDsaParams,
    pk: Uint8Array,
    opts?: MlDsaCreateOptions,
  ): Promise<MlDsaVerifier> {
    const verifier = new MlDsaVerifier(params);
    try {
      assertBytes(pk, "pk");
      if (byteLengthOf(pk) !== verifier._pkSize) {
        throw new Error("invalid public key");
      }
      // The key is read only once, here: what the verifier holds is derived
      // from the copy, so that it belongs together. See copyBytes().
      const key = copyBytes(pk);
      if (key.byteLength !== verifier._pkSize) {
        throw new Error("invalid public key");
      }
      const subtle = nativeSubtle(ownOption(opts, "useWebCrypto"));
      const native = await importNativeKey(
        subtle,
        "raw-public",
        key,
        params.name,
        "verify",
      );
      if (subtle !== undefined && native !== undefined) {
        // The verifier holds the copy of the key, and not what it decodes
        // to, which a verification of the native one does not need: see
        // _decodeKey().
        verifier._native = { subtle, key: native };
        verifier._pk = key;
      } else {
        verifier._importKey(key);
      }
      return verifier;
    } catch (e: unknown) {
      throw new MlDsaError(e);
    } finally {
      verifier._zeroHashes();
    }
  }

  /**
   * Decodes the public key, if the instance holds it undecoded still.
   *
   * A verifier which delegates to the Web Cryptography API is created with
   * the octets of the key alone. Decoding them, with the matrix A which is
   * expanded from them, is nearly all of what creating a verifier takes here,
   * and a verifier whose signatures the native one accepts needs none of it.
   * It is done when the verifier first verifies by itself: a signature which
   * the native one rejects, or where the native one fails.
   *
   * Every key of the length which was validated decodes, so that nothing is
   * found invalid here which creating the verifier would have rejected. The
   * caller must call _zeroHashes() afterwards.
   * @internal
   */
  protected _decodeKey(): void {
    const pk = this._pk;
    if (pk === undefined) return;
    this._importKey(pk);
    this._pk = undefined;
  }

  // pkDecode (FIPS 204, Algorithm 23). The caller must have validated the
  // length of the public key, and must call _zeroHashes() afterwards.
  private _importKey(pk: Uint8Array): void {
    const k = this._k;
    const t1 = newPolyVec(k);
    for (let i = 0; i < k; i++) {
      simpleBitUnpack(t1[i], pk, SEED_SIZE + i * T1_POLY_SIZE, T1_BITS);
      for (let j = 0; j < N; j++) t1[i][j] <<= D;
      ntt(t1[i]);
    }
    this._a = this._expandA(pk.subarray(0, SEED_SIZE));
    this._h(this._tr, pk);
    this._t1 = t1;
  }

  /**
   * The main part of ML-DSA.Verify_internal (FIPS 204, Algorithm 8), starting
   * from the message representative mu.
   *
   * It verifies with the public key which the instance holds. The caller
   * must have validated the type of the arguments, and must call
   * _zeroHashes() afterwards.
   * @internal
   */
  protected _verifyMu(mu: Uint8Array, sig: Uint8Array): boolean {
    if (byteLengthOf(sig) !== this._sigSize) {
      return false;
    }
    const k = this._k;
    const l = this._l;
    const gamma1 = this._gamma1;
    const gamma2 = this._gamma2;
    const omega = this._omega;

    // sigDecode
    const cTilde = sig.subarray(0, this._cTildeSize);
    const z = newPolyVec(l);
    let off = this._cTildeSize;
    for (let i = 0; i < l; i++) {
      bitUnpack(z[i], sig, off, this._zBits, gamma1);
      if (exceeds(z[i], gamma1 - this._beta)) {
        return false;
      }
      off += this._zPolySize;
    }
    // HintBitUnpack (FIPS 204, Algorithm 21)
    const hints = newPolyVec(k);
    let index = 0;
    for (let i = 0; i < k; i++) {
      const end = sig[off + omega + i];
      if (end < index || end > omega) {
        return false;
      }
      const first = index;
      for (; index < end; index++) {
        if (index > first && sig[off + index - 1] >= sig[off + index]) {
          return false;
        }
        hints[i][sig[off + index]] = 1;
      }
    }
    for (; index < omega; index++) {
      if (sig[off + index] !== 0) {
        return false;
      }
    }

    // not decoded yet if verify() did not call it: see _decodeKey()
    this._decodeKey();
    const a = this._a;
    const t1 = this._t1;
    const c = new Int32Array(N);
    this._sampleInBall(c, cTilde);
    ntt(c);
    for (let i = 0; i < l; i++) ntt(z[i]);

    // w'_approx = NTT^-1(A * NTT(z) - NTT(c) * NTT(t1 * 2^d))
    const w = new Int32Array(N);
    const w1Packed = new Uint8Array(k * this._w1PolySize);
    for (let i = 0; i < k; i++) {
      matrixRowMul(w, a[i], z);
      for (let j = 0; j < N; j++) w[j] -= montgomeryMul(c[j], t1[i][j]);
      reduce(w);
      invNtt(w);
      // w1' = UseHint(h, w'_approx)
      for (let j = 0; j < N; j++) {
        w[j] = useHint(w[j] + ((w[j] >> 31) & Q), hints[i][j], gamma2);
      }
      simpleBitPack(w1Packed, i * this._w1PolySize, w, this._w1Bits);
    }

    const cTilde2 = new Uint8Array(this._cTildeSize);
    this._h(cTilde2, mu, w1Packed);
    let diff = 0;
    for (let i = 0; i < cTilde.length; i++) {
      diff |= cTilde[i] ^ cTilde2[i];
    }
    return diff === 0;
  }
}

/**
 * What the factory functions return: a verifier of which nothing but the
 * name of the algorithm and verify() can be reached.
 *
 * The implementation is in a private field of JavaScript. A verifier holds
 * nothing secret, but its implementation has what a signer and key
 * generation also use: the prototype which they inherit from, and the
 * instances of the hash, whose methods are given a private key. Who could
 * reach them through a verifier, which anyone can create, could replace
 * such a method, and read the private key of a signer which it was only
 * given to sign with, or the one which is generated next.
 */
class MlDsaVerifierHandle implements MlDsaVerifierInterface {
  #verifier: MlDsaVerifier;

  constructor(verifier: MlDsaVerifier) {
    this.#verifier = verifier;
  }

  /** The name of the algorithm: the one of the parameter set. */
  get alg(): string {
    return this.#verifier.alg;
  }

  /** Verifies a signature: resolves to true if the signature is valid. */
  verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: MlDsaVerifyOptions,
  ): Promise<boolean> {
    return this.#verifier.verify(sig, msg, opts);
  }
}

/**
 * Creates a verifier which holds a public key, for a factory function.
 */
export async function createVerifierHandle(
  params: MlDsaParams,
  pk: Uint8Array,
  opts?: MlDsaCreateOptions,
): Promise<MlDsaVerifierInterface> {
  return new MlDsaVerifierHandle(await MlDsaVerifier._create(params, pk, opts));
}
