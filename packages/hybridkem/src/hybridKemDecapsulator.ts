import { HybridKemError } from "./errors.ts";
import { combine, expandSeed } from "./hash.ts";
import type {
  CreateKemDecapsulator,
  CreateTraditionalDecapsulator,
  HybridKemComponentOptions,
  HybridKemDecapFallback,
  HybridKemDecapsulatorInterface,
  HybridKemParams,
  KemDecapsulator,
  TraditionalDecapsulator,
} from "./interfaces.ts";
import { SEED_SIZE } from "./params.ts";
import { type Components, componentsOf, copyOf } from "./utils.ts";

const DESTROYED = "the decapsulator has been destroyed";

/**
 * Decapsulation of a hybrid KEM by its components, with the private key
 * which they hold, until `destroy()` erases it.
 */
class HybridKemDecapsulator implements HybridKemDecapsulatorInterface {
  #params: HybridKemParams;
  #destroyed = false;
  // The decapsulators of the components, which hold the private key: the
  // seed is not kept. They are private fields of JavaScript, not properties:
  // what serializes or inspects an instance must not reach them.
  #pq: KemDecapsulator;
  #t: TraditionalDecapsulator;
  // The public key of the traditional component, which the combiner takes.
  #pkT: Uint8Array;

  constructor(
    params: HybridKemParams,
    pq: KemDecapsulator,
    t: TraditionalDecapsulator,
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

  /** Decapsulates: returns sharedSecret. */
  async decap(ct: Uint8Array): Promise<Uint8Array> {
    const p = this.#params;
    let ssPq: Uint8Array | undefined;
    let ssT: Uint8Array | undefined;
    try {
      this.#assertAlive();
      // The ciphertext is read only once, here, and copied before await.
      const copy = copyOf(ct, p.pqCiphertextSize + p.tPublicKeySize, "ct");
      const ctT = copy.subarray(p.pqCiphertextSize);
      ssPq = await this.#pq.decap(copy.subarray(0, p.pqCiphertextSize));
      ssT = await this.#t.decap(ctT);
      // destroy() may have been called meanwhile: nothing is returned then.
      this.#assertAlive();
      return combine(ssPq, ssT, ctT, this.#pkT, p.label);
    } catch (e: unknown) {
      // What fails after destroy() fails for it: a component which is
      // destroyed tells it in its own words.
      throw new HybridKemError(this.#destroyed ? DESTROYED : e);
    } finally {
      // They determine the shared secret.
      ssPq?.fill(0);
      ssT?.fill(0);
    }
  }

  /** Erases the private key which the instance holds. */
  destroy(): void {
    this.#destroyed = true;
    this.#pq.destroy();
    this.#t.destroy();
  }

  #assertAlive(): void {
    if (this.#destroyed) {
      throw new Error(DESTROYED);
    }
  }
}

/**
 * Creates a decapsulator of the components for a private key, which is a
 * 32-octet seed: expandDecapsKeyG of draft-irtf-cfrg-hybrid-kems, Section
 * 5.1.1, which the functions of the components complete.
 */
async function create<P, T>(
  { p, pqOpts, tOpts }: Components<P, T>,
  sk: Uint8Array,
  createPq: CreateKemDecapsulator<P>,
  createT: CreateTraditionalDecapsulator<T>,
): Promise<HybridKemDecapsulatorInterface> {
  let expanded: Uint8Array | undefined;
  let pq: KemDecapsulator | undefined;
  let t: TraditionalDecapsulator | undefined;
  try {
    // The key is read only once, here, before anything is awaited: the
    // caller may erase it when the call returns. The copy is erased as
    // soon as it is expanded.
    const seed = copyOf(sk, SEED_SIZE, "sk");
    try {
      expanded = expandSeed(seed, p.pqSeedSize + p.tSeedSize);
    } finally {
      seed.fill(0);
    }
    pq = await createPq(expanded.subarray(0, p.pqSeedSize), pqOpts);
    t = await createT(expanded.subarray(p.pqSeedSize), tOpts);
    let pkT: Uint8Array;
    try {
      pkT = copyOf(t.publicKey, p.tPublicKeySize, "publicKey");
    } catch {
      throw new Error(`the components are not those of ${p.name}`);
    }
    return new HybridKemDecapsulator(p, pq, t, pkT);
  } catch (e: unknown) {
    pq?.destroy();
    t?.destroy();
    throw new HybridKemError(e);
  } finally {
    // The decapsulators of the components replace the seed.
    expanded?.fill(0);
  }
}

/**
 * Decapsulation of a hybrid KEM by its components: the value of the option
 * `fallback` of the function which creates a decapsulator of the hybrid
 * KEM, e.g. {@link createMlKem768X25519Decapsulator}.
 *
 * The hybrid KEM is the one of the traditional component: MLKEM768-X25519
 * for {@link createX25519Decapsulator}, MLKEM768-P256 for
 * {@link createP256Decapsulator}, and MLKEM1024-P384 for
 * {@link createP384Decapsulator}. The private key is a seed, which SHAKE256
 * expands into the seeds of the components.
 *
 * @param createPq The function of the post-quantum component which creates
 *   a decapsulator: `createMlKem768Decapsulator` or
 *   `createMlKem1024Decapsulator` of `@webpqc/mlkem`.
 * @param createT The function of the traditional component which creates a
 *   decapsulator.
 * @param opts The options of the functions of the components: see
 *   {@link HybridKemComponentOptions}.
 * @returns The value to pass as the option `fallback`.
 * @throws {HybridKemError} If a function of a component is not valid.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem768X25519Decapsulator,
 *   createX25519Decapsulator,
 *   hybridKemDecap,
 *   x25519,
 * } from "@webpqc/hybridkem";
 * import { createMlKem768Decapsulator, mlKem768Decap } from "@webpqc/mlkem";
 *
 * // MLKEM768-X25519 of the Web Cryptography API, and its components where
 * // the runtime does not have it: ML-KEM-768 and X25519 of the Web
 * // Cryptography API, and those in TypeScript where it has neither.
 * const fallback = hybridKemDecap(
 *   createMlKem768Decapsulator,
 *   createX25519Decapsulator,
 *   { pq: { fallback: mlKem768Decap }, t: { fallback: x25519 } },
 * );
 *
 * async function decap(sk: Uint8Array, ct: Uint8Array) {
 *   const recipient = await createMlKem768X25519Decapsulator(sk, {
 *     fallback,
 *   });
 *   try {
 *     return await recipient.decap(ct);
 *   } finally {
 *     recipient.destroy();
 *   }
 * }
 * ```
 */
export function hybridKemDecap<P = never, T = never>(
  createPq: CreateKemDecapsulator<P>,
  createT: CreateTraditionalDecapsulator<T>,
  opts?: HybridKemComponentOptions<P, T>,
): HybridKemDecapFallback {
  let c: Components<P, T>;
  try {
    c = componentsOf(createPq, createT, opts);
  } catch (e: unknown) {
    throw new HybridKemError(e);
  }
  return {
    alg: c.p.name,
    _decapsulator: (sk) => create(c, sk, createPq, createT),
  };
}
