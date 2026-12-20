import { checkModulus } from "./checks.ts";
import { MlKemError } from "./errors.ts";
import type { MlKemDecapsulatorInterface } from "./interfaces.ts";
import {
  baseOf,
  type DecapKey,
  type MlKemBase,
  newDecapKey,
  zeroKey,
} from "./mlKemBase.ts";
import { decodeEncapKey, kPkeEncrypt } from "./mlKemEncapsulator.ts";
import { deriveKey } from "./mlKemKeyGen.ts";
import {
  ctSizeOf,
  type MlKemDecapParams,
  type MlKemParams,
  pkSizeOf,
  SEED_SIZE,
  skSizeOf,
} from "./params.ts";
import {
  multiply,
  ntt,
  nttInverse,
  type Poly,
  polyFromBytes,
  polyToMsg,
  reduce,
  subtract,
} from "./poly.ts";
import {
  assertBytes,
  byteLengthOf,
  constantTimeCompare,
  copyBytes,
  getCrypto,
} from "./utils.ts";

/**
 * Decodes a decapsulation key in the expanded form into `key`: false unless
 * it passes the hash check (FIPS 203, Section 7.3) and the modulus check of
 * the encapsulation key in it, which decapsulation encrypts with. The caller
 * must have checked its length, and must call `b._zero()` afterwards.
 */
export function decodeDecapKey(
  p: MlKemParams,
  b: MlKemBase,
  key: DecapKey,
  dk: Uint8Array,
): boolean {
  const k = p.k;
  const pk = dk.subarray(384 * k, 384 * k + pkSizeOf(p));
  if (!checkModulus(pk, k)) {
    return false;
  }
  decodeEncapKey(b, key, pk);
  // Both are public values; the comparison is constant-time anyway.
  const h = dk.subarray(768 * k + 32, 768 * k + 64);
  if (constantTimeCompare(key.h, h) !== 1) {
    return false;
  }
  for (let i = 0; i < k; i++) {
    polyFromBytes(key.sHat[i], dk, i * 384);
  }
  key.z.set(dk.subarray(768 * k + 64, 768 * k + 96));
  return true;
}

// K-PKE.Decrypt (FIPS 203, Algorithm 15) of `ct`, into the message `m`.
function kPkeDecrypt(
  p: MlKemDecapParams,
  b: MlKemBase,
  sHat: Poly[],
  ct: Uint8Array,
  m: Uint8Array,
): void {
  const k = p.k;
  const u = b._u;
  const v = b._v;
  const w = b._w;
  const uSize = 32 * p.du * k;
  p.decompressU(u, ct.subarray(0, uSize));
  p.decompressV(v, ct.subarray(uSize));
  for (let i = 0; i < k; i++) {
    ntt(u[i]);
  }
  // w = v - NTT^-1(sHat^T * NTT(u))
  nttInverse(multiply(w, sHat, u));
  polyToMsg(m, reduce(subtract(v, w)));
}

/**
 * ML-KEM.Decaps_internal (FIPS 203, Algorithm 18): the shared secret. The
 * caller must have checked the length of `ct`, and must call `b._zero()`
 * afterwards.
 */
export function decapsInternal(
  p: MlKemDecapParams,
  b: MlKemBase,
  key: DecapKey,
  ct: Uint8Array,
): Uint8Array {
  const m = b._msg;
  kPkeDecrypt(p, b, key.sHat, ct, m);
  const [k2, r] = b._g(m, key.h);
  const kBar = b._j(key.z, ct);
  kPkeEncrypt(p, b, key, m, r, b._ct);
  // Branch-free select. mask is all ones when the re-encryption matches
  // and zero otherwise, so neither the branch predictor nor the memory
  // access pattern depends on the comparison result, which is the bit
  // the FO transform exists to hide.
  const mask = -constantTimeCompare(ct, b._ct);
  const ss = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    ss[i] = kBar[i] ^ ((kBar[i] ^ k2[i]) & mask);
  }
  return ss;
}

/**
 * Decapsulation of ML-KEM in TypeScript, with the private key which the
 * instance holds, until `destroy()` erases it.
 */
export class MlKemDecapsulator implements MlKemDecapsulatorInterface {
  #params: MlKemDecapParams;
  // The private key which the instance holds, decoded. They are private
  // fields of JavaScript, not properties: what serializes or inspects an
  // instance must not copy the private key to where destroy() cannot erase
  // it.
  #destroyed = false;
  #key: DecapKey;

  private constructor(params: MlKemDecapParams) {
    this.#params = params;
    this.#key = newDecapKey(params.k);
  }

  /** Decapsulates: returns sharedSecret. */
  // deno-lint-ignore require-await
  async decap(ct: Uint8Array): Promise<Uint8Array> {
    try {
      this.#assertAlive();
      assertBytes(ct, "ct");
      if (byteLengthOf(ct) !== ctSizeOf(this.#params)) {
        throw new Error("Invalid ct size");
      }
      // The ciphertext is read only once, here: see copyBytes().
      const copy = copyBytes(ct);
      // Another thread may have grown its buffer, if it is shared.
      if (copy.byteLength !== ctSizeOf(this.#params)) {
        throw new Error("Invalid ct size");
      }
      const b = baseOf(this.#params);
      try {
        return decapsInternal(this.#params, b, this.#key, copy);
      } finally {
        b._zero();
      }
    } catch (e: unknown) {
      throw new MlKemError(e);
    }
  }

  /** Erases the private key which the instance holds. */
  destroy(): void {
    this.#destroyed = true;
    zeroKey(this.#key);
  }

  #assertAlive(): void {
    if (this.#destroyed) {
      throw new Error("the decapsulator has been destroyed");
    }
  }

  /**
   * Creates a decapsulator which holds a private key: a 64-octet seed, or a
   * decapsulation key of FIPS 203.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _create(
    params: MlKemDecapParams,
    sk: Uint8Array,
  ): Promise<MlKemDecapsulator> {
    const decapsulator = new MlKemDecapsulator(params);
    let key: Uint8Array | undefined;
    try {
      assertBytes(sk, "sk");
      const size = byteLengthOf(sk);
      if (size !== SEED_SIZE && size !== skSizeOf(params)) {
        throw new Error("Invalid decapsulation key");
      }
      // The key is read only once, here: see copyBytes().
      key = copyBytes(sk);
      // Another thread may have grown its buffer, if it is shared.
      if (key.byteLength !== size) {
        throw new Error("Invalid decapsulation key");
      }
      const b = baseOf(params);
      try {
        if (size === SEED_SIZE) {
          deriveKey(params, b, decapsulator.#key, key);
        } else if (!decodeDecapKey(params, b, decapsulator.#key, key)) {
          throw new Error("Invalid decapsulation key");
        }
      } finally {
        b._zero();
      }
      return decapsulator;
    } catch (e: unknown) {
      decapsulator.destroy();
      throw new MlKemError(e);
    } finally {
      // The decoded key replaces it.
      key?.fill(0);
    }
  }

  /**
   * Generates a key pair, and creates a decapsulator which holds its private
   * key: [publicKey, decapsulator].
   * @internal
   */
  // deno-lint-ignore require-await
  static async _generate(
    params: MlKemDecapParams,
  ): Promise<[Uint8Array, MlKemDecapsulator]> {
    const decapsulator = new MlKemDecapsulator(params);
    let seed: Uint8Array | undefined;
    try {
      seed = new Uint8Array(SEED_SIZE);
      getCrypto().getRandomValues(seed);
      const b = baseOf(params);
      try {
        // Key generation gives the decoded private key, which is kept
        // instead of the seed.
        return [deriveKey(params, b, decapsulator.#key, seed), decapsulator];
      } finally {
        b._zero();
      }
    } catch (e: unknown) {
      decapsulator.destroy();
      throw new MlKemError(e);
    } finally {
      seed?.fill(0);
    }
  }
}
