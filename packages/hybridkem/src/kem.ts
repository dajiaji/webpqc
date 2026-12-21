import { HybridKemError } from "./errors.ts";
import type {
  HybridKemDecapFallback,
  HybridKemDecapsulatorInterface,
  HybridKemDecapsulatorOptions,
  HybridKemEncapsulatorInterface,
  HybridKemEncapsulatorOptions,
  HybridKemKeyGenOptions,
  HybridKemParams,
  KemEncapOptions,
} from "./interfaces.ts";
import {
  deriveNativePublicKey,
  generateNativeKeyPair,
  importNativeKey,
  type KemSubtle,
  type NativeKey,
  nativeSubtle,
} from "./native.ts";
import { SEED_SIZE } from "./params.ts";
import { copyOf, ownOption } from "./utils.ts";

// The operations of a hybrid KEM in the runtime's Web Cryptography API, each
// with the one by the components which the caller gives as the option
// `fallback`, if any. Nothing here refers to the components, to the combiner
// or to the hash functions, so that an application which gives no fallback
// does not bundle them.

const DESTROYED = "the decapsulator has been destroyed";

/** Where an operation runs. */
interface Route<F> {
  /** The Web Cryptography API, unless it is not to be used. */
  readonly subtle: KemSubtle | undefined;
  /** The option `fallback`. */
  readonly fallback: F | undefined;
}

/**
 * Reads the options `fallback` and `forceFallback`. `member` is a function
 * which a fallback of the operation has, and one of another operation has
 * not.
 */
function routeOf<F extends { readonly alg: string }>(
  p: HybridKemParams,
  opts: { fallback?: F; forceFallback?: boolean } | undefined,
  member: keyof F,
): Route<F> {
  if (opts != null && Object.getOwnPropertyDescriptor(opts, "useWebCrypto")) {
    throw new Error(
      "useWebCrypto was removed: use fallback and forceFallback instead",
    );
  }
  const fallback = ownOption(opts, "fallback");
  if (
    fallback !== undefined &&
    (typeof fallback !== "object" || fallback === null ||
      typeof fallback[member] !== "function" || fallback.alg !== p.name)
  ) {
    throw new Error(`fallback is not the one of ${p.name} for the operation`);
  }
  const force = ownOption(opts, "forceFallback");
  if (force !== undefined && typeof force !== "boolean") {
    throw new Error("forceFallback must be a boolean");
  }
  if (force === true) {
    if (fallback === undefined) {
      throw new Error("forceFallback needs the option fallback");
    }
    return { subtle: undefined, fallback };
  }
  // With a fallback, not where the Web Cryptography API prints a warning.
  return { subtle: nativeSubtle(p, fallback !== undefined), fallback };
}

/** The message of an operation which cannot do without a fallback. */
function unavailable(p: HybridKemParams, what?: string): string {
  return what === undefined
    ? `${p.name} of the Web Cryptography API is not available: pass the option fallback`
    : `the Web Cryptography API cannot ${what}: pass the option fallback`;
}

/** The fallback, which the operation cannot do without. */
function need<F>(p: HybridKemParams, fallback: F | undefined): F {
  if (fallback === undefined) {
    throw new Error(unavailable(p));
  }
  return fallback;
}

/**
 * Generates a key pair [publicKey, privateKey], whose private key is a
 * 32-octet seed.
 * @internal
 */
export async function generateKeyPair(
  p: HybridKemParams,
  opts?: HybridKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  try {
    const { subtle, fallback } = routeOf(p, opts, "_generateKeyPair");
    return await generateNativeKeyPair(subtle, p, SEED_SIZE) ??
      await need(p, fallback)._generateKeyPair();
  } catch (e: unknown) {
    throw new HybridKemError(e);
  }
}

/**
 * Derives a key pair [publicKey, privateKey] from a 32-octet seed, which is
 * the private key itself.
 * @internal
 */
export async function deriveKeyPair(
  p: HybridKemParams,
  seed: Uint8Array,
  opts?: HybridKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  let copy: Uint8Array | undefined;
  try {
    const { subtle, fallback } = routeOf(p, opts, "_deriveKeyPair");
    if (subtle === undefined) {
      return await need(p, fallback)._deriveKeyPair(seed);
    }
    // The public key is derived from the copy which is returned as the
    // private key, so that they belong together.
    copy = copyOf(seed, SEED_SIZE, "seed");
    const pk = await deriveNativePublicKey(subtle, p, copy);
    if (pk !== undefined) {
      const sk = copy;
      copy = undefined;
      return [pk, sk];
    }
    return await need(p, fallback)._deriveKeyPair(copy);
  } catch (e: unknown) {
    throw new HybridKemError(e);
  } finally {
    // The fallback returns a copy of its own.
    copy?.fill(0);
  }
}

/**
 * Encapsulation in the Web Cryptography API, with the public key which the
 * instance holds.
 */
class Encapsulator implements HybridKemEncapsulatorInterface {
  #p: HybridKemParams;
  // The key in the Web Cryptography API, until it fails with a fallback to
  // go on with.
  #native: NativeKey | undefined;
  // The encapsulator of the fallback, if there is one.
  #soft: HybridKemEncapsulatorInterface | undefined;

  constructor(
    p: HybridKemParams,
    native: NativeKey,
    soft: HybridKemEncapsulatorInterface | undefined,
  ) {
    this.#p = p;
    this.#native = native;
    this.#soft = soft;
  }

  /** The name of the hybrid KEM. */
  get alg(): string {
    return this.#p.name;
  }

  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  async encap(opts?: KemEncapOptions): Promise<[Uint8Array, Uint8Array]> {
    try {
      const soft = this.#soft;
      // It is read only once, here.
      const seed = ownOption(opts, "seed");
      if (seed !== undefined) {
        // The Web Cryptography API cannot be given a seed.
        if (soft === undefined) {
          throw new Error(unavailable(this.#p, "encapsulate with a seed"));
        }
        // The fallback checks and copies it as it is called, before await:
        // the caller may reuse the buffer right after the call.
        return await soft.encap({ seed });
      }
      const native = this.#native;
      if (native !== undefined) {
        const res = await this.#nativeEncap(native);
        if (res !== undefined) return res;
        if (soft === undefined) {
          // It is tried again in the next call.
          throw new Error("the Web Cryptography API failed to encapsulate");
        }
        // It is not tried again.
        this.#native = undefined;
      }
      return await (soft as HybridKemEncapsulatorInterface).encap();
    } catch (e: unknown) {
      throw new HybridKemError(e);
    }
  }

  /** Returns undefined on failure. */
  async #nativeEncap(
    native: NativeKey,
  ): Promise<[Uint8Array, Uint8Array] | undefined> {
    const p = this.#p;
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
    return undefined;
  }
}

/**
 * Creates an encapsulator which holds a public key.
 * @internal
 */
export async function createEncapsulator(
  p: HybridKemParams,
  pk: Uint8Array,
  opts?: HybridKemEncapsulatorOptions,
): Promise<HybridKemEncapsulatorInterface> {
  try {
    const { subtle, fallback } = routeOf(p, opts, "_encapsulator");
    if (subtle === undefined) {
      return await need(p, fallback)._encapsulator(pk);
    }
    // The key is read only once, here.
    const key = copyOf(pk, p.pqPublicKeySize + p.tPublicKeySize, "pk");
    // The components of a fallback check their parts of the key, which the
    // runtimes do not do alike when they import the whole: with a fallback,
    // a key is rejected on every runtime alike.
    const soft = await fallback?._encapsulator(key);
    const native = await importNativeKey(
      subtle,
      "raw-public",
      key,
      p.name,
      "encapsulateBits",
    );
    return native === undefined
      ? need(p, soft)
      : new Encapsulator(p, native, soft);
  } catch (e: unknown) {
    throw new HybridKemError(e);
  }
}

/**
 * Decapsulation in the Web Cryptography API, with the private key which the
 * instance holds, until `destroy()` erases it.
 */
class Decapsulator implements HybridKemDecapsulatorInterface {
  #p: HybridKemParams;
  #destroyed = false;
  // The key in the Web Cryptography API.
  #native: NativeKey | undefined;
  #fallback: HybridKemDecapFallback | undefined;
  // The 32-octet seed, for the fallback, until its decapsulator is created.
  // It is a private field of JavaScript, not a property: what serializes or
  // inspects an instance must not copy the private key to where destroy()
  // cannot erase it. It is not kept where there is no fallback.
  #seed: Uint8Array | undefined;
  // The decapsulator of the fallback, which is created when it is first
  // needed: never, as long as the Web Cryptography API decapsulates.
  #soft: Promise<HybridKemDecapsulatorInterface> | undefined;
  // The same, once it is created, for destroy() to erase its key at once.
  #created: HybridKemDecapsulatorInterface | undefined;

  constructor(
    p: HybridKemParams,
    native: NativeKey,
    fallback: HybridKemDecapFallback | undefined,
    seed: Uint8Array | undefined,
  ) {
    this.#p = p;
    this.#native = native;
    this.#fallback = fallback;
    this.#seed = seed;
  }

  /** The name of the hybrid KEM. */
  get alg(): string {
    return this.#p.name;
  }

  /** Decapsulates: returns sharedSecret. */
  async decap(ct: Uint8Array): Promise<Uint8Array> {
    const p = this.#p;
    let ss: Uint8Array | undefined;
    try {
      this.#assertAlive();
      // The ciphertext is read only once, here. The copy is made before
      // await, also for the fallback.
      const copy = copyOf(ct, p.pqCiphertextSize + p.tPublicKeySize, "ct");
      const native = this.#native;
      if (native !== undefined) {
        ss = await this.#nativeDecap(native, copy);
        // destroy() may have been called meanwhile: nothing is returned
        // then, whichever does the work.
        this.#assertAlive();
        if (ss !== undefined) {
          const res = ss;
          ss = undefined;
          return res;
        }
        if (this.#seed === undefined && this.#soft === undefined) {
          // The private key is only in the Web Cryptography API.
          throw new Error("the Web Cryptography API failed to decapsulate");
        }
      }
      // The fallback, for this ciphertext only: a runtime may reject one
      // which the hybrid KEM defines a shared secret for (an X25519 part of
      // low order, on Node.js), and whoever sends it must not turn the Web
      // Cryptography API off for the others.
      this.#soft ??= this.#softOf(this.#seed as Uint8Array);
      const soft = await this.#soft;
      this.#assertAlive();
      ss = await soft.decap(copy);
      this.#assertAlive();
      const res = ss;
      ss = undefined;
      return res;
    } catch (e: unknown) {
      // What fails after destroy() fails for it: a fallback which is
      // destroyed tells it in its own words.
      throw new HybridKemError(this.#destroyed ? DESTROYED : e);
    } finally {
      // A shared secret which is not returned is erased.
      ss?.fill(0);
    }
  }

  /** Erases the private key which the instance holds. */
  destroy(): void {
    this.#destroyed = true;
    this.#native = undefined;
    this.#seed?.fill(0);
    this.#seed = undefined;
    // The one which is yet to be created is destroyed when it is: see
    // #softOf().
    this.#created?.destroy();
    this.#created = undefined;
  }

  #assertAlive(): void {
    if (this.#destroyed) {
      throw new Error(DESTROYED);
    }
  }

  // The decapsulator of the fallback, which replaces the seed.
  async #softOf(seed: Uint8Array): Promise<HybridKemDecapsulatorInterface> {
    this.#seed = undefined;
    let creating: Promise<HybridKemDecapsulatorInterface>;
    try {
      creating = (this.#fallback as HybridKemDecapFallback)
        ._decapsulator(seed);
    } finally {
      // The fallback has read the seed when the call returns, and it is
      // erased before anything is awaited: destroy() cannot reach it while
      // the decapsulator is being created.
      seed.fill(0);
    }
    const soft = await creating;
    if (this.#destroyed) {
      // destroy() could not reach it.
      soft.destroy();
    } else {
      this.#created = soft;
    }
    return soft;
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
          { name: this.#p.name },
          native.key,
          ct as Uint8Array<ArrayBuffer>,
        ),
      );
      if (ss.byteLength === 32) return ss;
    } catch {
      // falls back
    }
    // A shared secret which is not returned is erased.
    ss?.fill(0);
    return undefined;
  }
}

/**
 * Creates a decapsulator which holds a private key: a 32-octet seed.
 * @internal
 */
export async function createDecapsulator(
  p: HybridKemParams,
  sk: Uint8Array,
  opts?: HybridKemDecapsulatorOptions,
): Promise<HybridKemDecapsulatorInterface> {
  let key: Uint8Array | undefined;
  try {
    const { subtle, fallback } = routeOf(p, opts, "_decapsulator");
    if (subtle === undefined) {
      return await need(p, fallback)._decapsulator(sk);
    }
    // The key is read only once, here.
    key = copyOf(sk, SEED_SIZE, "sk");
    const native = await importNativeKey(
      subtle,
      "raw-seed",
      key,
      p.name,
      "decapsulateBits",
    );
    if (native === undefined) {
      return await need(p, fallback)._decapsulator(key);
    }
    // The seed is kept only for the fallback.
    const seed = fallback === undefined ? undefined : key;
    if (seed !== undefined) key = undefined;
    return new Decapsulator(p, native, fallback, seed);
  } catch (e: unknown) {
    throw new HybridKemError(e);
  } finally {
    // The key in the Web Cryptography API, or the decapsulators of the
    // components of the fallback, replace it.
    key?.fill(0);
  }
}
