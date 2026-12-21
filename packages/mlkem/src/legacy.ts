import { checkModulus } from "./checks.ts";
import { MlKemError } from "./errors.ts";
import type { MlKemInterface } from "./interfaces.ts";
import { baseOf } from "./mlKemBase.ts";
import { decapsInternal, decodeDecapKey } from "./mlKemDecapsulator.ts";
import { decodeEncapKey, encapsInternal } from "./mlKemEncapsulator.ts";
import { deriveKeyPairInternal } from "./mlKemKeyGen.ts";
import {
  ctSizeOf,
  ML_KEM_1024_DECAP,
  ML_KEM_512_DECAP,
  ML_KEM_768_DECAP,
  type MlKemDecapParams,
  pkSizeOf,
  skSizeOf,
} from "./params.ts";
import { copyBytes, getCrypto } from "./utils.ts";

// The API of 3.0, which takes the keys in every call and holds none. It is
// to be removed in 4.0.

// A copy of an input of `size` octets, of which the caller has checked the
// length: the input is read only once, here, so that it does not change while
// it is in use. The length is checked again on the copy, as another thread
// may have grown the buffer, if it is shared.
function copyOf(value: Uint8Array, size: number, message: string): Uint8Array {
  const copy = copyBytes(value);
  if (copy.byteLength !== size) {
    copy.fill(0);
    throw new Error(message);
  }
  return copy;
}

// The synchronous operations of `createMlKem*()`.
class MlKemSync implements MlKemInterface {
  #params: MlKemDecapParams;
  #api: Crypto;

  constructor(params: MlKemDecapParams, api: Crypto) {
    this.#params = params;
    this.#api = api;
  }

  generateKeyPair(): [Uint8Array, Uint8Array] {
    const rnd = new Uint8Array(64);
    try {
      this.#api.getRandomValues(rnd);
      return deriveKeyPairInternal(this.#params, rnd);
    } catch (e: unknown) {
      throw new MlKemError(e);
    } finally {
      // d || z recovers the whole private key, so do not leave it behind
      rnd.fill(0);
    }
  }

  deriveKeyPair(seed: Uint8Array): [Uint8Array, Uint8Array] {
    let copy: Uint8Array | undefined;
    try {
      if (seed.byteLength !== 64) {
        throw new Error("seed must be 64 bytes in length");
      }
      copy = copyOf(seed, 64, "seed must be 64 bytes in length");
      return deriveKeyPairInternal(this.#params, copy);
    } catch (e: unknown) {
      throw new MlKemError(e);
    } finally {
      // d || z recovers the whole private key, so do not leave it behind
      copy?.fill(0);
    }
  }

  encap(pk: Uint8Array, seed?: Uint8Array): [Uint8Array, Uint8Array] {
    const p = this.#params;
    const b = baseOf(p);
    let m: Uint8Array | undefined;
    try {
      if (pk.length !== pkSizeOf(p)) {
        throw new Error("invalid encapsulation key");
      }
      if (seed == undefined) {
        m = new Uint8Array(32);
        this.#api.getRandomValues(m);
      } else {
        if (seed.byteLength !== 32) {
          throw new Error("seed must be 32 bytes in length");
        }
        m = copyOf(seed, 32, "seed must be 32 bytes in length");
      }
      const ek = copyOf(pk, pkSizeOf(p), "invalid encapsulation key");
      if (!checkModulus(ek, p.k)) {
        throw new Error("invalid encapsulation key");
      }
      decodeEncapKey(b, b._key, ek);
      return encapsInternal(p, b, b._key, m);
    } catch (e: unknown) {
      throw new MlKemError(e);
    } finally {
      // m determines the shared secret. It is a copy: a supplied seed belongs
      // to the caller.
      m?.fill(0);
      b._zero();
    }
  }

  decap(ct: Uint8Array, sk: Uint8Array): Uint8Array {
    const p = this.#params;
    const b = baseOf(p);
    let dk: Uint8Array | undefined;
    try {
      if (ct.byteLength !== ctSizeOf(p)) {
        throw new Error("Invalid ct size");
      }
      if (sk.length !== skSizeOf(p)) {
        throw new Error("Invalid decapsulation key");
      }
      const c = copyOf(ct, ctSizeOf(p), "Invalid ct size");
      dk = copyOf(sk, skSizeOf(p), "Invalid decapsulation key");
      if (!decodeDecapKey(p, b, b._key, dk)) {
        throw new Error("Invalid decapsulation key");
      }
      return decapsInternal(p, b, b._key, c);
    } catch (e: unknown) {
      throw new MlKemError(e);
    } finally {
      // The decoded key, which b._zero() wipes, replaces the copy.
      dk?.fill(0);
      b._zero();
    }
  }
}

// The asynchronous operations of the `MlKem*` classes.
class MlKemAsync {
  #params: MlKemDecapParams;
  #impl: MlKemSync | undefined;

  constructor(params: MlKemDecapParams) {
    this.#params = params;
  }

  // Binds the Web Cryptography API when it is first needed.
  #setup(): MlKemSync {
    return this.#impl ??= new MlKemSync(this.#params, getCrypto());
  }

  /**
   * Generates a keypair [publicKey, privateKey].
   *
   * @returns A keypair [publicKey, privateKey].
   * @throws {@link MlKemError}
   */
  // deno-lint-ignore require-await
  async generateKeyPair(): Promise<[Uint8Array, Uint8Array]> {
    return this.#setup().generateKeyPair();
  }

  /**
   * Derives a keypair [publicKey, privateKey] deterministically from a
   * 64-octet seed.
   *
   * @param seed A 64-octet seed for the deterministic key generation.
   * @returns A keypair [publicKey, privateKey].
   * @throws {@link MlKemError}
   */
  // deno-lint-ignore require-await
  async deriveKeyPair(seed: Uint8Array): Promise<[Uint8Array, Uint8Array]> {
    return this.#setup().deriveKeyPair(seed);
  }

  /**
   * Generates a ciphertext for the public key and a shared secret.
   *
   * @param pk A public key.
   * @param seed An optional 32-octet seed for the deterministic shared secret generation.
   *   It is as secret as the shared secret, and must not be used again.
   * @returns A ciphertext (the encapsulation of the shared secret) and a shared secret.
   * @throws {@link MlKemError}
   */
  // deno-lint-ignore require-await
  async encap(
    pk: Uint8Array,
    seed?: Uint8Array,
  ): Promise<[Uint8Array, Uint8Array]> {
    return this.#setup().encap(pk, seed);
  }

  /**
   * Generates a shared secret from the encapsulated ciphertext and the
   * private key.
   *
   * @param ct A ciphertext generated by {@link encap}.
   * @param sk A private key.
   * @returns A shared secret.
   * @throws {@link MlKemError}
   */
  // deno-lint-ignore require-await
  async decap(ct: Uint8Array, sk: Uint8Array): Promise<Uint8Array> {
    return this.#setup().decap(ct, sk);
  }
}

/**
 * ML-KEM-512 with asynchronous operations which take the keys.
 *
 * @deprecated Use {@link createMlKem512Encapsulator} and
 * {@link createMlKem512Decapsulator} instead. This class will be removed in
 * 4.0.0.
 */
export class MlKem512 extends MlKemAsync {
  constructor() {
    super(ML_KEM_512_DECAP);
  }
}

/**
 * ML-KEM-768 with asynchronous operations which take the keys.
 *
 * @deprecated Use {@link createMlKem768Encapsulator} and
 * {@link createMlKem768Decapsulator} instead. This class will be removed in
 * 4.0.0.
 */
export class MlKem768 extends MlKemAsync {
  constructor() {
    super(ML_KEM_768_DECAP);
  }
}

/**
 * ML-KEM-1024 with asynchronous operations which take the keys.
 *
 * @deprecated Use {@link createMlKem1024Encapsulator} and
 * {@link createMlKem1024Decapsulator} instead. This class will be removed in
 * 4.0.0.
 */
export class MlKem1024 extends MlKemAsync {
  constructor() {
    super(ML_KEM_1024_DECAP);
  }
}

/**
 * Creates an ML-KEM-512 instance with synchronous operations which take the
 * keys.
 *
 * @deprecated Use {@link createMlKem512Encapsulator} and
 * {@link createMlKem512Decapsulator} instead. This function will be removed
 * in 4.0.0.
 *
 * @returns A promise that resolves to an {@link MlKemInterface} instance.
 */
// deno-lint-ignore require-await
export async function createMlKem512(): Promise<MlKemInterface> {
  return new MlKemSync(ML_KEM_512_DECAP, getCrypto());
}

/**
 * Creates an ML-KEM-768 instance with synchronous operations which take the
 * keys.
 *
 * @deprecated Use {@link createMlKem768Encapsulator} and
 * {@link createMlKem768Decapsulator} instead. This function will be removed
 * in 4.0.0.
 *
 * @returns A promise that resolves to an {@link MlKemInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createMlKem768 } from "@webpqc/mlkem";
 *
 * const ctx = await createMlKem768();
 * const [pk, sk] = ctx.generateKeyPair();       // sync
 * const [ct, ssS] = ctx.encap(pk);              // sync
 * const ssR = ctx.decap(ct, sk);                // sync
 * // ssS and ssR contain the same bytes
 * ```
 */
// deno-lint-ignore require-await
export async function createMlKem768(): Promise<MlKemInterface> {
  return new MlKemSync(ML_KEM_768_DECAP, getCrypto());
}

/**
 * Creates an ML-KEM-1024 instance with synchronous operations which take
 * the keys.
 *
 * @deprecated Use {@link createMlKem1024Encapsulator} and
 * {@link createMlKem1024Decapsulator} instead. This function will be removed
 * in 4.0.0.
 *
 * @returns A promise that resolves to an {@link MlKemInterface} instance.
 */
// deno-lint-ignore require-await
export async function createMlKem1024(): Promise<MlKemInterface> {
  return new MlKemSync(ML_KEM_1024_DECAP, getCrypto());
}
