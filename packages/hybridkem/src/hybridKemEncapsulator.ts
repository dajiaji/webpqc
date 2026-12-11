import { HybridKemError } from "./errors.ts";
import { combine } from "./hash.ts";
import type {
  CreateKemEncapsulator,
  CreateTraditionalEncapsulator,
  HybridKemEncapsulatorInterface,
  HybridKemParams,
  KemCreateOptions,
  KemEncapOptions,
  KemEncapsulator,
} from "./interfaces.ts";
import { importNativeKey, type NativeKey, nativeSubtle } from "./native.ts";
import { concat, copyOf, ownOption, paramsOf, pqOptionsOf } from "./utils.ts";

/**
 * Encapsulation of a hybrid KEM with the public key which the instance
 * holds.
 */
class HybridKemEncapsulator implements HybridKemEncapsulatorInterface {
  #params: HybridKemParams;
  #pq: KemEncapsulator;
  #t: KemEncapsulator;
  // The public key of the traditional component, which the combiner takes.
  #pkT: Uint8Array;
  // The key in the Web Cryptography API, if delegated to.
  #native: NativeKey | undefined;

  constructor(
    params: HybridKemParams,
    pq: KemEncapsulator,
    t: KemEncapsulator,
    pkT: Uint8Array,
    native: NativeKey | undefined,
  ) {
    this.#params = params;
    this.#pq = pq;
    this.#t = t;
    this.#pkT = pkT;
    this.#native = native;
  }

  /** The name of the hybrid KEM. */
  get alg(): string {
    return this.#params.name;
  }

  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  async encap(opts?: KemEncapOptions): Promise<[Uint8Array, Uint8Array]> {
    const p = this.#params;
    let seed: Uint8Array | undefined;
    let ssPq: Uint8Array | undefined;
    let ssT: Uint8Array | undefined;
    try {
      const given = ownOption(opts, "seed");
      if (given === undefined) {
        const native = this.#native;
        if (native !== undefined) {
          const res = await this.#nativeEncap(native);
          if (res !== undefined) return res;
        }
      } else {
        // The Web Cryptography API cannot be given the seed.
        seed = copyOf(given, p.pqEncapSeedSize + p.tSeedSize, "seed");
      }
      let ctPq: Uint8Array;
      let ctT: Uint8Array;
      [ctPq, ssPq] = await this.#pq.encap(
        seed && { seed: seed.subarray(0, p.pqEncapSeedSize) },
      );
      [ctT, ssT] = await this.#t.encap(
        seed && { seed: seed.subarray(p.pqEncapSeedSize) },
      );
      if (
        ctPq.length !== p.pqCiphertextSize || ctT.length !== p.tPublicKeySize
      ) {
        throw new Error(`the components are not those of ${p.name}`);
      }
      return [concat(ctPq, ctT), combine(ssPq, ssT, ctT, this.#pkT, p.label)];
    } catch (e: unknown) {
      throw new HybridKemError(e);
    } finally {
      // They determine the shared secret.
      seed?.fill(0);
      ssPq?.fill(0);
      ssT?.fill(0);
    }
  }

  /** Returns undefined on failure. */
  async #nativeEncap(
    native: NativeKey,
  ): Promise<[Uint8Array, Uint8Array] | undefined> {
    const p = this.#params;
    let ss: Uint8Array | undefined;
    try {
      const res = await native.subtle.encapsulateBits(
        { name: p.name },
        native.key,
      );
      ss = new Uint8Array(res.sharedKey);
      const ct = new Uint8Array(res.ciphertext);
      if (
        ct.byteLength === p.pqCiphertextSize + p.tPublicKeySize &&
        ss.byteLength === 32
      ) {
        return [ct, ss];
      }
    } catch {
      // falls back
    }
    // A shared secret which is not returned is erased.
    ss?.fill(0);
    this.#native = undefined;
    return undefined;
  }
}

/**
 * Creates an encapsulator of a hybrid KEM which holds a public key.
 *
 * The hybrid KEM is the one of the traditional component: MLKEM768-X25519
 * for {@link createX25519Encapsulator}, MLKEM768-P256 for
 * {@link createP256Encapsulator}, and MLKEM1024-P384 for
 * {@link createP384Encapsulator}. The shared secret is 32 octets in length.
 *
 * @param pk A public key: the one of the post-quantum component followed by
 *   the one of the traditional component (1216, 1249 and 1665 octets,
 *   respectively).
 * @param createPq The function of the post-quantum component which creates
 *   an encapsulator: `createMlKem768Encapsulator` or
 *   `createMlKem1024Encapsulator` of `@webpqc/mlkem`.
 * @param createT The function of the traditional component which creates an
 *   encapsulator.
 * @param opts Options, which the function of each component is given: see
 *   {@link KemCreateOptions}.
 * @returns A promise that resolves to a
 *   {@link HybridKemEncapsulatorInterface} instance.
 * @throws {HybridKemError} If the public key or a function of a component
 *   is not valid, or the two components are not of one hybrid KEM.
 *
 * @example
 *
 * ```ts
 * import {
 *   createHybridKemEncapsulator,
 *   createX25519Encapsulator,
 * } from "@webpqc/hybridkem";
 * import { createMlKem768Encapsulator } from "@webpqc/mlkem";
 *
 * async function encap(pk: Uint8Array) {
 *   const encapsulator = await createHybridKemEncapsulator(
 *     pk,
 *     createMlKem768Encapsulator,
 *     createX25519Encapsulator,
 *   );
 *   const [ct, ss] = await encapsulator.encap();
 *   return { alg: encapsulator.alg, ct, ss }; // alg: "MLKEM768-X25519"
 * }
 * ```
 */
export async function createHybridKemEncapsulator<
  O extends KemCreateOptions = KemCreateOptions,
>(
  pk: Uint8Array,
  createPq: CreateKemEncapsulator,
  createT: CreateTraditionalEncapsulator<O>,
  opts?: O,
): Promise<HybridKemEncapsulatorInterface> {
  try {
    const p = paramsOf(createT);
    const useWebCrypto = ownOption(opts, "useWebCrypto");
    const subtle = nativeSubtle(useWebCrypto, p);
    // The key is read only once, here.
    const key = copyOf(pk, p.pqPublicKeySize + p.tPublicKeySize, "pk");
    const pkT = key.slice(p.pqPublicKeySize);
    // The components check their parts of the key, which the runtimes do
    // not do alike when they import the whole.
    const pq = await createPq(
      key.subarray(0, p.pqPublicKeySize),
      pqOptionsOf(useWebCrypto),
    );
    const t = await createT(pkT, opts);
    return new HybridKemEncapsulator(
      p,
      pq,
      t,
      pkT,
      await importNativeKey(
        subtle,
        "raw-public",
        key,
        p.name,
        "encapsulateBits",
      ),
    );
  } catch (e: unknown) {
    throw new HybridKemError(e);
  }
}
