import { checkModulus, copyEncapSeed, copySeed } from "./checks.ts";
import { MlKemError } from "./errors.ts";
import type {
  MlKemDecapFallback,
  MlKemDecapsulatorInterface,
  MlKemDecapsulatorOptions,
  MlKemEncapFallback,
  MlKemEncapOptions,
  MlKemEncapsulatorInterface,
  MlKemEncapsulatorOptions,
  MlKemKeyGenOptions,
} from "./interfaces.ts";
import {
  deriveNativePublicKey,
  generateNativeKey,
  generateNativeKeyPair,
  importNativeKey,
  type KemSubtle,
  type NativeKey,
  nativeSubtle,
} from "./native.ts";
import {
  ctSizeOf,
  type MlKemSet,
  pkSizeOf,
  SEED_SIZE,
  skSizeOf,
} from "./params.ts";
import { assertBytes, byteLengthOf, copyBytes, ownOption } from "./utils.ts";

// The operations of ML-KEM in the runtime's Web Cryptography API, each with
// the one in TypeScript which the caller gives as the option `fallback`, if
// any. Nothing here refers to the implementation in TypeScript, so that an
// application which gives no fallback does not bundle it.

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
  p: MlKemSet,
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
  return { subtle: nativeSubtle(p.name, fallback !== undefined), fallback };
}

/** The fallback, which the operation cannot do without. */
function need<F>(p: MlKemSet, fallback: F | undefined, what?: string): F {
  if (fallback === undefined) {
    throw new Error(
      what === undefined
        ? `${p.name} of the Web Cryptography API is not available: pass the option fallback`
        : `the Web Cryptography API cannot ${what}: pass the option fallback`,
    );
  }
  return fallback;
}

/**
 * Generates a key pair [publicKey, privateKey], whose private key is a
 * 64-octet seed.
 * @internal
 */
export async function generateKeyPair(
  p: MlKemSet,
  opts?: MlKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  try {
    const { subtle, fallback } = routeOf(p, opts, "_generateKeyPair");
    return await generateNativeKeyPair(subtle, p.name, pkSizeOf(p)) ??
      await need(p, fallback)._generateKeyPair();
  } catch (e: unknown) {
    throw new MlKemError(e);
  }
}

/**
 * Derives a key pair [publicKey, privateKey] from a 64-octet seed, which is
 * the private key itself.
 * @internal
 */
export async function deriveKeyPair(
  p: MlKemSet,
  seed: Uint8Array,
  opts?: MlKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  let copy: Uint8Array | undefined;
  try {
    const { subtle, fallback } = routeOf(p, opts, "_deriveKeyPair");
    if (subtle === undefined) {
      return await need(p, fallback)._deriveKeyPair(seed);
    }
    // The public key is derived from the copy which is returned as the
    // private key, so that they belong together.
    copy = copySeed(seed);
    const pk = await deriveNativePublicKey(subtle, p.name, copy, pkSizeOf(p));
    if (pk !== undefined) {
      const sk = copy;
      copy = undefined;
      return [pk, sk];
    }
    return await need(p, fallback)._deriveKeyPair(copy);
  } catch (e: unknown) {
    throw new MlKemError(e);
  } finally {
    // The fallback returns a copy of its own.
    copy?.fill(0);
  }
}

/**
 * Encapsulation in the Web Cryptography API, with the public key which the
 * instance holds.
 */
class Encapsulator implements MlKemEncapsulatorInterface {
  #p: MlKemSet;
  // The key in the Web Cryptography API, until it fails with a fallback to
  // go on with.
  #native: NativeKey | undefined;
  #fallback: MlKemEncapFallback | undefined;
  // The public key, for the fallback.
  #pk: Uint8Array;
  // The encapsulator of the fallback, which is created when it is first
  // needed: never, as long as the Web Cryptography API encapsulates.
  #soft: Promise<MlKemEncapsulatorInterface> | undefined;

  constructor(
    p: MlKemSet,
    native: NativeKey,
    fallback: MlKemEncapFallback | undefined,
    pk: Uint8Array,
  ) {
    this.#p = p;
    this.#native = native;
    this.#fallback = fallback;
    this.#pk = pk;
  }

  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  async encap(opts?: MlKemEncapOptions): Promise<[Uint8Array, Uint8Array]> {
    let seed: Uint8Array | undefined;
    try {
      // It is read only once, here.
      const given = ownOption(opts, "seed");
      if (given !== undefined) {
        // The Web Cryptography API cannot be given a seed.
        need(this.#p, this.#fallback, "encapsulate with a seed");
        // The seed is copied before await, as the fallback may be yet to be
        // created: the caller may reuse the buffer right after the call.
        seed = copyEncapSeed(given);
      }
      const native = this.#native;
      if (seed === undefined && native !== undefined) {
        const res = await this.#nativeEncap(native);
        if (res !== undefined) return res;
        if (this.#fallback === undefined) {
          // It is tried again in the next call.
          throw new Error("the Web Cryptography API failed to encapsulate");
        }
        // It is not tried again.
        this.#native = undefined;
      }
      this.#soft ??= (this.#fallback as MlKemEncapFallback)._encapsulator(
        this.#pk,
      );
      return await (await this.#soft).encap(
        seed === undefined ? undefined : { seed },
      );
    } catch (e: unknown) {
      throw new MlKemError(e);
    } finally {
      // The fallback has made a copy of its own.
      seed?.fill(0);
    }
  }

  /** Returns undefined on failure. */
  async #nativeEncap(
    native: NativeKey,
  ): Promise<[Uint8Array, Uint8Array] | undefined> {
    let ss: Uint8Array | undefined;
    try {
      const res = await native.subtle.encapsulateBits(
        { name: this.#p.name },
        native.key,
      );
      ss = new Uint8Array(res.sharedKey);
      const ct = new Uint8Array(res.ciphertext);
      if (ct.byteLength === ctSizeOf(this.#p) && ss.byteLength === 32) {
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
  p: MlKemSet,
  pk: Uint8Array,
  opts?: MlKemEncapsulatorOptions,
): Promise<MlKemEncapsulatorInterface> {
  try {
    const { subtle, fallback } = routeOf(p, opts, "_encapsulator");
    if (subtle === undefined) {
      // The fallback checks the key as it is checked below.
      return await need(p, fallback)._encapsulator(pk);
    }
    assertBytes(pk, "pk");
    if (byteLengthOf(pk) !== pkSizeOf(p)) {
      throw new Error("invalid encapsulation key");
    }
    // The key is read only once, here: see copyBytes().
    const key = copyBytes(pk);
    // Another thread may have grown its buffer, if it is shared. The modulus
    // is checked here also for the runtimes which import any key of the
    // length (Deno 2.9).
    if (key.byteLength !== pkSizeOf(p) || !checkModulus(key, p.k)) {
      throw new Error("invalid encapsulation key");
    }
    const native = await importNativeKey(
      subtle,
      "raw-public",
      key,
      p.name,
      "encapsulateBits",
    );
    return native === undefined
      ? await need(p, fallback)._encapsulator(key)
      : new Encapsulator(p, native, fallback, key);
  } catch (e: unknown) {
    throw new MlKemError(e);
  }
}

/**
 * Decapsulation in the Web Cryptography API, with the private key which the
 * instance holds, until `destroy()` erases it.
 */
class Decapsulator implements MlKemDecapsulatorInterface {
  #p: MlKemSet;
  #destroyed = false;
  // The key in the Web Cryptography API, until it fails with a fallback to
  // go on with.
  #native: NativeKey | undefined;
  #fallback: MlKemDecapFallback | undefined;
  // The 64-octet seed, for the fallback, until its decapsulator is created.
  // It is a private field of JavaScript, not a property: what serializes or
  // inspects an instance must not copy the private key to where destroy()
  // cannot erase it. It is not kept where there is no fallback, nor is there
  // one if the Web Cryptography API generated the key.
  #seed: Uint8Array | undefined;
  // The decapsulator of the fallback, which is created when it is first
  // needed: never, as long as the Web Cryptography API decapsulates.
  #soft: Promise<MlKemDecapsulatorInterface> | undefined;
  // The same, once it is created, for destroy() to erase its key at once.
  #created: MlKemDecapsulatorInterface | undefined;

  constructor(
    p: MlKemSet,
    native: NativeKey,
    fallback: MlKemDecapFallback | undefined,
    seed: Uint8Array | undefined,
  ) {
    this.#p = p;
    this.#native = native;
    this.#fallback = fallback;
    this.#seed = seed;
  }

  /** Decapsulates: returns sharedSecret. */
  async decap(ct: Uint8Array): Promise<Uint8Array> {
    try {
      this.#assertAlive();
      assertBytes(ct, "ct");
      if (byteLengthOf(ct) !== ctSizeOf(this.#p)) {
        throw new Error("Invalid ct size");
      }
      // The ciphertext is read only once, here: see copyBytes(). The copy is
      // made before await, also for the fallback.
      const copy = copyBytes(ct);
      // Another thread may have grown its buffer, if it is shared.
      if (copy.byteLength !== ctSizeOf(this.#p)) {
        throw new Error("Invalid ct size");
      }
      const native = this.#native;
      if (native !== undefined) {
        const ss = await this.#nativeDecap(native, copy);
        if (ss !== undefined) return ss;
        this.#assertAlive();
        if (this.#seed === undefined && this.#soft === undefined) {
          // The private key is only in the Web Cryptography API, which
          // keeps it for the next call.
          throw new Error("the Web Cryptography API failed to decapsulate");
        }
        // It is not tried again.
        this.#native = undefined;
      }
      this.#soft ??= this.#softOf(this.#seed as Uint8Array);
      const soft = await this.#soft;
      this.#assertAlive();
      return await soft.decap(copy);
    } catch (e: unknown) {
      throw new MlKemError(e);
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
      throw new Error("the decapsulator has been destroyed");
    }
  }

  // The decapsulator of the fallback, which replaces the seed.
  async #softOf(seed: Uint8Array): Promise<MlKemDecapsulatorInterface> {
    this.#seed = undefined;
    try {
      const soft = await (this.#fallback as MlKemDecapFallback)._decapsulator(
        seed,
      );
      if (this.#destroyed) {
        // destroy() could not reach it.
        soft.destroy();
      } else {
        this.#created = soft;
      }
      return soft;
    } finally {
      seed.fill(0);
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
 * Creates a decapsulator which holds a private key: a 64-octet seed, or a
 * decapsulation key of FIPS 203.
 * @internal
 */
export async function createDecapsulator(
  p: MlKemSet,
  sk: Uint8Array,
  opts?: MlKemDecapsulatorOptions,
): Promise<MlKemDecapsulatorInterface> {
  let key: Uint8Array | undefined;
  try {
    const { subtle, fallback } = routeOf(p, opts, "_decapsulator");
    if (subtle === undefined) {
      // The fallback checks the key as it is checked below.
      return await need(p, fallback)._decapsulator(sk);
    }
    assertBytes(sk, "sk");
    const size = byteLengthOf(sk);
    if (size !== SEED_SIZE && size !== skSizeOf(p)) {
      throw new Error("Invalid decapsulation key");
    }
    if (size !== SEED_SIZE) {
      // The Web Cryptography API takes only a seed.
      return await need(
        p,
        fallback,
        "take a decapsulation key in the expanded form",
      )._decapsulator(sk);
    }
    // The key is read only once, here: see copyBytes().
    key = copyBytes(sk);
    // Another thread may have grown its buffer, if it is shared.
    if (key.byteLength !== SEED_SIZE) {
      throw new Error("Invalid decapsulation key");
    }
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
    throw new MlKemError(e);
  } finally {
    // The key in the Web Cryptography API, or the one which the fallback
    // has decoded, replaces it.
    key?.fill(0);
  }
}

/**
 * Generates a key pair, and creates a decapsulator which holds its private
 * key: [publicKey, decapsulator].
 * @internal
 */
export async function generateDecapsulator(
  p: MlKemSet,
  opts?: MlKemDecapsulatorOptions,
): Promise<[Uint8Array, MlKemDecapsulatorInterface]> {
  try {
    const { subtle, fallback } = routeOf(p, opts, "_generateDecapsulator");
    // The Web Cryptography API generates the key pair if it can. The private
    // key then stays there, and cannot be exported: there is nothing which
    // a fallback could go on with.
    const generated = await generateNativeKey(subtle, p.name, pkSizeOf(p));
    return generated === undefined
      ? await need(p, fallback)._generateDecapsulator()
      : [generated[0], new Decapsulator(p, generated[1], undefined, undefined)];
  } catch (e: unknown) {
    throw new MlKemError(e);
  }
}
