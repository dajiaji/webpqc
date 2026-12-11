import { HybridKemError } from "./errors.ts";
import { combine, expandSeed } from "./hash.ts";
import { SEED_SIZE } from "./hybridKemKeyGen.ts";
import type {
  CreateKemDecapsulator,
  CreateTraditionalDecapsulator,
  HybridKemDecapsulatorInterface,
  HybridKemParams,
  KemCreateOptions,
  KemDecapsulator,
  TraditionalDecapsulator,
} from "./interfaces.ts";
import { importNativeKey, type NativeKey, nativeSubtle } from "./native.ts";
import { copyOf, ownOption, paramsOf, pqOptionsOf } from "./utils.ts";

const DESTROYED = "the decapsulator has been destroyed";

/** The decapsulators of the components, with what the combiner takes. */
interface Components {
  pq: KemDecapsulator;
  t: TraditionalDecapsulator;
  // The public key of the traditional component.
  pkT: Uint8Array;
}

/**
 * Decapsulation of a hybrid KEM with the private key which the instance
 * holds, until `destroy()` erases it.
 */
class HybridKemDecapsulator<O extends KemCreateOptions>
  implements HybridKemDecapsulatorInterface {
  #params: HybridKemParams;
  // The private key which the instance holds. They are private fields of
  // JavaScript, not properties: what serializes or inspects an instance must
  // not copy the private key to where destroy() cannot erase it.
  #destroyed = false;
  // The 32-octet seed, until the decapsulators of the components are created
  // from it.
  #seed: Uint8Array | undefined;
  // The decapsulators of the components, created when this implementation
  // first needs them: never, as long as the Web Cryptography API
  // decapsulates.
  #pending: Promise<Components> | undefined;
  #components: Components | undefined;
  #createPq: CreateKemDecapsulator;
  #createT: CreateTraditionalDecapsulator<O>;
  #opts: O | undefined;
  // What the function of the post-quantum component is given of them.
  #pqOpts: KemCreateOptions | undefined;
  // The key in the Web Cryptography API, if delegated to.
  #native: NativeKey | undefined;

  private constructor(
    params: HybridKemParams,
    seed: Uint8Array,
    createPq: CreateKemDecapsulator,
    createT: CreateTraditionalDecapsulator<O>,
    opts: O | undefined,
    pqOpts: KemCreateOptions | undefined,
  ) {
    this.#params = params;
    this.#seed = seed;
    this.#createPq = createPq;
    this.#createT = createT;
    this.#opts = opts;
    this.#pqOpts = pqOpts;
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
      // The ciphertext is read only once, here. The copy is made before
      // await, also for the fallback.
      const copy = copyOf(ct, p.pqCiphertextSize + p.tPublicKeySize, "ct");
      const native = this.#native;
      if (native !== undefined) {
        const ss = await this.#nativeDecap(native, copy);
        // destroy() may have been called meanwhile: nothing is returned
        // then, whichever does the work.
        if (this.#destroyed) ss?.fill(0);
        this.#assertAlive();
        if (ss !== undefined) return ss;
      }
      const c = await this.#ready();
      const ctT = copy.subarray(p.pqCiphertextSize);
      ssPq = await c.pq.decap(copy.subarray(0, p.pqCiphertextSize));
      ssT = await c.t.decap(ctT);
      this.#assertAlive();
      return combine(ssPq, ssT, ctT, c.pkT, p.label);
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
    this.#native = undefined;
    this.#seed?.fill(0);
    this.#components?.pq.destroy();
    this.#components?.t.destroy();
  }

  #assertAlive(): void {
    if (this.#destroyed) {
      throw new Error(DESTROYED);
    }
  }

  /** The decapsulators of the components, which are created once. */
  #ready(): Promise<Components> {
    return this.#pending ??= this.#create();
  }

  /**
   * expandDecapsKeyG of draft-irtf-cfrg-hybrid-kems, Section 5.1.1, which
   * the functions of the components complete.
   */
  async #create(): Promise<Components> {
    const p = this.#params;
    const seed = this.#seed as Uint8Array;
    // The seed is read before await: destroy() may erase it meanwhile.
    const expanded = expandSeed(seed, p.pqSeedSize + p.tSeedSize);
    let pq: KemDecapsulator | undefined;
    let t: TraditionalDecapsulator | undefined;
    try {
      pq = await this.#createPq(
        expanded.subarray(0, p.pqSeedSize),
        this.#pqOpts,
      );
      t = await this.#createT(expanded.subarray(p.pqSeedSize), this.#opts);
      let pkT: Uint8Array;
      try {
        pkT = copyOf(t.publicKey, p.tPublicKeySize, "publicKey");
      } catch {
        throw new Error(`the components are not those of ${p.name}`);
      }
      this.#assertAlive();
      // The decapsulators replace the seed.
      seed.fill(0);
      this.#seed = undefined;
      return this.#components = { pq, t, pkT };
    } catch (e: unknown) {
      pq?.destroy();
      t?.destroy();
      throw e;
    } finally {
      expanded.fill(0);
    }
  }

  /** Returns undefined on failure. */
  async #nativeDecap(
    native: NativeKey,
    ct: Uint8Array,
  ): Promise<Uint8Array | undefined> {
    let ss: Uint8Array | undefined;
    try {
      ss = new Uint8Array(
        await native.subtle.decapsulateBits(
          { name: this.#params.name },
          native.key,
          ct as Uint8Array<ArrayBuffer>,
        ),
      );
      if (ss.byteLength === 32) return ss;
    } catch {
      // Falls back, for this ciphertext only: a runtime may reject one which
      // the hybrid KEM defines a shared secret for (an X25519 part of low
      // order, on Node.js), and whoever sends it must not turn the Web
      // Cryptography API off for the others.
    }
    // A shared secret which is not returned is erased.
    ss?.fill(0);
    return undefined;
  }

  /**
   * Creates a decapsulator which holds a private key: a 32-octet seed.
   * @internal
   */
  static async _create<O extends KemCreateOptions>(
    sk: Uint8Array,
    createPq: CreateKemDecapsulator,
    createT: CreateTraditionalDecapsulator<O>,
    opts?: O,
  ): Promise<HybridKemDecapsulator<O>> {
    let decapsulator: HybridKemDecapsulator<O> | undefined;
    try {
      const p = paramsOf(createT);
      const useWebCrypto = ownOption(opts, "useWebCrypto");
      const subtle = nativeSubtle(useWebCrypto, p);
      // The key is read only once, here.
      const seed = copyOf(sk, SEED_SIZE, "sk");
      decapsulator = new HybridKemDecapsulator(
        p,
        seed,
        createPq,
        createT,
        opts,
        pqOptionsOf(useWebCrypto),
      );
      decapsulator.#native = await importNativeKey(
        subtle,
        "raw-seed",
        seed,
        p.name,
        "decapsulateBits",
      );
      if (decapsulator.#native === undefined) {
        await decapsulator.#ready();
      }
      return decapsulator;
    } catch (e: unknown) {
      decapsulator?.destroy();
      throw new HybridKemError(e);
    }
  }
}

/**
 * Creates a decapsulator of a hybrid KEM which holds a private key.
 *
 * The hybrid KEM is the one of the traditional component: MLKEM768-X25519
 * for {@link createX25519Decapsulator}, MLKEM768-P256 for
 * {@link createP256Decapsulator}, and MLKEM1024-P384 for
 * {@link createP384Decapsulator}.
 *
 * Call `destroy()` of the decapsulator to erase the private key which it
 * holds, when it is no longer needed.
 *
 * @param sk A private key: a 32-octet seed.
 * @param createPq The function of the post-quantum component which creates
 *   a decapsulator: `createMlKem768Decapsulator` or
 *   `createMlKem1024Decapsulator` of `@webpqc/mlkem`.
 * @param createT The function of the traditional component which creates a
 *   decapsulator.
 * @param opts Options, which the function of each component is given: see
 *   {@link KemCreateOptions}.
 * @returns A promise that resolves to a
 *   {@link HybridKemDecapsulatorInterface} instance.
 * @throws {HybridKemError} If the private key or a function of a component
 *   is not valid, or the two components are not of one hybrid KEM.
 *
 * @example
 *
 * ```ts
 * import {
 *   createHybridKemDecapsulator,
 *   createX25519Decapsulator,
 * } from "@webpqc/hybridkem";
 * import { createMlKem768Decapsulator } from "@webpqc/mlkem";
 *
 * async function decap(sk: Uint8Array, ct: Uint8Array) {
 *   const decapsulator = await createHybridKemDecapsulator(
 *     sk,
 *     createMlKem768Decapsulator,
 *     createX25519Decapsulator,
 *   );
 *   try {
 *     return await decapsulator.decap(ct);
 *   } finally {
 *     decapsulator.destroy();
 *   }
 * }
 * ```
 */
export function createHybridKemDecapsulator<
  O extends KemCreateOptions = KemCreateOptions,
>(
  sk: Uint8Array,
  createPq: CreateKemDecapsulator,
  createT: CreateTraditionalDecapsulator<O>,
  opts?: O,
): Promise<HybridKemDecapsulatorInterface> {
  return HybridKemDecapsulator._create(sk, createPq, createT, opts);
}
