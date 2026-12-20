import { HybridKemError } from "./errors.ts";
import { combine } from "./hash.ts";
import type {
  CreateKemEncapsulator,
  CreateTraditionalEncapsulator,
  HybridKemComponentOptions,
  HybridKemEncapFallback,
  HybridKemEncapsulatorInterface,
  HybridKemParams,
  KemEncapOptions,
  KemEncapsulator,
} from "./interfaces.ts";
import {
  type Components,
  componentsOf,
  concat,
  copyOf,
  ownOption,
} from "./utils.ts";

/**
 * Encapsulation of a hybrid KEM by its components, with the public key
 * which the instance holds.
 */
class HybridKemEncapsulator implements HybridKemEncapsulatorInterface {
  #params: HybridKemParams;
  #pq: KemEncapsulator;
  #t: KemEncapsulator;
  // The public key of the traditional component, which the combiner takes.
  #pkT: Uint8Array;

  constructor(
    params: HybridKemParams,
    pq: KemEncapsulator,
    t: KemEncapsulator,
    pkT: Uint8Array,
  ) {
    this.#params = params;
    this.#pq = pq;
    this.#t = t;
    this.#pkT = pkT;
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
      // The seed is read only once, here, and copied before await.
      const given = ownOption(opts, "seed");
      if (given !== undefined) {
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
}

/** Creates an encapsulator of the components for a public key. */
async function create<P, T>(
  { p, pqOpts, tOpts }: Components<P, T>,
  pk: Uint8Array,
  createPq: CreateKemEncapsulator<P>,
  createT: CreateTraditionalEncapsulator<T>,
): Promise<HybridKemEncapsulatorInterface> {
  try {
    // The key is read only once, here.
    const key = copyOf(pk, p.pqPublicKeySize + p.tPublicKeySize, "pk");
    const pkT = key.slice(p.pqPublicKeySize);
    // The components check their parts of the key.
    const pq = await createPq(key.subarray(0, p.pqPublicKeySize), pqOpts);
    const t = await createT(pkT, tOpts);
    return new HybridKemEncapsulator(p, pq, t, pkT);
  } catch (e: unknown) {
    throw new HybridKemError(e);
  }
}

/**
 * Encapsulation of a hybrid KEM by its components: the value of the option
 * `fallback` of the function which creates an encapsulator of the hybrid
 * KEM, e.g. {@link createMlKem768X25519Encapsulator}.
 *
 * The hybrid KEM is the one of the traditional component: MLKEM768-X25519
 * for {@link createX25519Encapsulator}, MLKEM768-P256 for
 * {@link createP256Encapsulator}, and MLKEM1024-P384 for
 * {@link createP384Encapsulator}. The shared secret is SHA3-256 of those of
 * the components, and of the ciphertext and the public key of the
 * traditional one.
 *
 * @param createPq The function of the post-quantum component which creates
 *   an encapsulator: `createMlKem768Encapsulator` or
 *   `createMlKem1024Encapsulator` of `@webpqc/mlkem`.
 * @param createT The function of the traditional component which creates an
 *   encapsulator.
 * @param opts The options of the functions of the components: see
 *   {@link HybridKemComponentOptions}.
 * @returns The value to pass as the option `fallback`.
 * @throws {HybridKemError} If a function of a component is not valid.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem768X25519Encapsulator,
 *   createX25519Encapsulator,
 *   hybridKemEncap,
 *   x25519,
 * } from "@webpqc/hybridkem";
 * import { createMlKem768Encapsulator, mlKem768Encap } from "@webpqc/mlkem";
 *
 * // MLKEM768-X25519 of the Web Cryptography API, and its components where
 * // the runtime does not have it: ML-KEM-768 and X25519 of the Web
 * // Cryptography API, and those in TypeScript where it has neither.
 * const fallback = hybridKemEncap(
 *   createMlKem768Encapsulator,
 *   createX25519Encapsulator,
 *   { pq: { fallback: mlKem768Encap }, t: { fallback: x25519 } },
 * );
 *
 * async function encap(pk: Uint8Array) {
 *   const sender = await createMlKem768X25519Encapsulator(pk, { fallback });
 *   return await sender.encap(); // [ciphertext, sharedSecret]
 * }
 * ```
 */
export function hybridKemEncap<P = never, T = never>(
  createPq: CreateKemEncapsulator<P>,
  createT: CreateTraditionalEncapsulator<T>,
  opts?: HybridKemComponentOptions<P, T>,
): HybridKemEncapFallback {
  let c: Components<P, T>;
  try {
    c = componentsOf(createPq, createT, opts);
  } catch (e: unknown) {
    throw new HybridKemError(e);
  }
  return {
    alg: c.p.name,
    _encapsulator: (pk) => create(c, pk, createPq, createT),
  };
}
