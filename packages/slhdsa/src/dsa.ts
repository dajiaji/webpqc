import { SlhDsaError } from "./errors.ts";
import type {
  SlhDsaKeyGenOptions,
  SlhDsaSignerInterface,
  SlhDsaSignerOptions,
  SlhDsaSignFallback,
  SlhDsaSignOptions,
  SlhDsaVerifierInterface,
  SlhDsaVerifierOptions,
  SlhDsaVerifyFallback,
  SlhDsaVerifyOptions,
} from "./interfaces.ts";
import {
  generateNativeKeyPair,
  importNativeKey,
  type NativeKey,
  nativeParams,
  nativeSubtle,
} from "./native.ts";
import { pkSize, sigSize, skSize, type SlhDsaParams } from "./params.ts";
import {
  assertBytes,
  byteLengthOf,
  checkContext,
  copyBytes,
  ownOption,
} from "./utils.ts";

// This module has no runtime dependencies on the TypeScript implementations.
// Only the caller's fallback can reach them.

/** Where an operation runs. */
interface Route<F> {
  /** The Web Cryptography API, unless it is not to be used. */
  readonly subtle: SubtleCrypto | undefined;
  /** The option `fallback`. */
  readonly fallback: F | undefined;
}

/**
 * Reads the options `fallback` and `forceFallback`. `member` is a function
 * which a fallback of the operation has, and one of another operation has
 * not.
 */
function routeOf<F extends { readonly alg: string }>(
  p: SlhDsaParams,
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
  return { subtle: nativeSubtle(fallback !== undefined), fallback };
}

/** The fallback, which the operation cannot do without. */
function need<F>(p: SlhDsaParams, fallback: F | undefined, what?: string): F {
  if (fallback === undefined) {
    throw new Error(
      what === undefined
        ? `${p.name} of the Web Cryptography API is not available: pass the option fallback`
        : `the Web Cryptography API cannot ${what}: pass the option fallback`,
    );
  }
  return fallback;
}

/** @internal */
export async function generate(
  p: SlhDsaParams,
  opts?: SlhDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  try {
    const { subtle, fallback } = routeOf(p, opts, "_generateKeyPair");
    const pair = await generateNativeKeyPair(subtle, p.name, p.n);
    return pair ?? await need(p, fallback)._generateKeyPair();
  } catch (e) {
    throw new SlhDsaError(e);
  }
}

/** @internal */
export async function createSigner(
  p: SlhDsaParams,
  sk: Uint8Array,
  opts?: SlhDsaSignerOptions,
): Promise<SlhDsaSignerInterface> {
  let key: Uint8Array | undefined;
  try {
    const { subtle, fallback } = routeOf(p, opts, "_signer");
    assertBytes(sk, "sk");
    const size = byteLengthOf(sk);
    if (size !== skSize(p)) throw new Error("invalid private key");
    key = copyBytes(sk);
    if (key.byteLength !== size) throw new Error("invalid private key");

    const native = await importNativeKey(
      subtle,
      "raw-private",
      key,
      p.name,
      "sign",
      fallback === undefined,
    );
    if (!native) return need(p, fallback)._signer(key);
    const signer = new Signer(p, native, key, fallback);
    // A signer with a fallback owns the copy until first use or destroy().
    if (fallback) key = undefined;
    return signer;
  } catch (e) {
    throw new SlhDsaError(e);
  } finally {
    key?.fill(0);
  }
}

class Signer implements SlhDsaSignerInterface {
  #p: SlhDsaParams;
  #native: NativeKey | undefined;
  #noContext = false;
  #destroyed = false;
  #key?: Uint8Array;
  #create?: SlhDsaSignFallback["_signer"];
  #fallback?: SlhDsaSignerInterface;
  #pk?: Uint8Array;
  #verify?: SlhDsaSignFallback["_check"];
  constructor(
    p: SlhDsaParams,
    native: NativeKey,
    key: Uint8Array,
    fallback?: SlhDsaSignFallback,
  ) {
    this.#p = p;
    this.#native = native;
    this.#pk = key.slice(pkSize(p));
    this.#verify = fallback?._check;
    if (fallback) {
      this.#create = fallback._signer;
      this.#key = key;
    }
  }

  get alg(): string {
    return this.#p.name;
  }

  destroy(): void {
    this.#destroyed = true;
    this.#native = undefined;
    this.#key?.fill(0);
    this.#key = undefined;
    this.#fallback?.destroy();
    this.#fallback = undefined;
  }

  #software(reason?: string): SlhDsaSignerInterface {
    if (this.#destroyed) throw new Error("the signer has been destroyed");
    if (this.#fallback) return this.#fallback;
    const create = need(this.#p, this.#create, reason);
    const key = this.#key!;
    try {
      return this.#fallback = create(key);
    } catch (e) {
      this.destroy();
      throw e;
    } finally {
      key.fill(0);
      this.#key = undefined;
    }
  }

  // The runtime may accept a private key whose embedded public key is
  // inconsistent. Check the first signature before trusting this key.
  async #check(
    native: NativeKey,
    sig: Uint8Array,
    msg: Uint8Array,
    ctx: Uint8Array,
  ): Promise<boolean> {
    const pk = this.#pk;
    if (!pk) return true;
    if (this.#destroyed) return false;
    if (this.#verify) {
      if (!await this.#verify(pk).verify(sig, msg, { context: ctx })) {
        return false;
      }
    } else {
      const verifier = await importNativeKey(
        native.subtle,
        "raw-public",
        pk,
        this.#p.name,
        "verify",
      );
      if (
        !verifier ||
        (await native.subtle.verify(
            nativeParams(this.#p.name, ctx),
            verifier.key,
            sig as Uint8Array<ArrayBuffer>,
            msg as Uint8Array<ArrayBuffer>,
          )) !== true
      ) return false;
    }
    this.#pk = undefined;
    return true;
  }

  async sign(msg: Uint8Array, opts?: SlhDsaSignOptions): Promise<Uint8Array> {
    try {
      // Read all getters before checking the key or the caller's buffers.
      const context = ownOption(opts, "context");
      const seed = ownOption(opts, "seed");
      const deterministic = ownOption(opts, "deterministic");
      if (deterministic !== undefined && typeof deterministic !== "boolean") {
        throw new Error("deterministic must be a boolean");
      }
      if (this.#destroyed) throw new Error("the signer has been destroyed");
      assertBytes(msg, "msg");
      const ctx = checkContext(context);
      if (seed !== undefined || deterministic) {
        // The TypeScript signer consumes the supplied randomness synchronously.
        return this.#software("sign with a seed or deterministically").sign(
          msg,
          { context: ctx, seed, deterministic },
        );
      }
      const native = this.#native;
      if (native && !(ctx.byteLength && this.#noContext)) {
        msg = copyBytes(msg);
        try {
          const sig = new Uint8Array(
            await native.subtle.sign(
              nativeParams(this.#p.name, ctx),
              native.key,
              msg as Uint8Array<ArrayBuffer>,
            ),
          );
          if (
            sig.byteLength === sigSize(this.#p) &&
            await this.#check(native, sig, msg, ctx)
          ) return sig;
        } catch (e) {
          if (!this.#create && (e as Error)?.name === "NotSupportedError") {
            throw new Error(
              "Native signing is not available for these options: pass the option fallback",
            );
          }
        }
        if (!this.#create) {
          throw new Error("the Web Cryptography API failed to sign");
        }
        if (ctx.byteLength) this.#noContext = true;
        else this.#native = undefined;
      }
      return this.#software().sign(msg, { context: ctx });
    } catch (e) {
      throw new SlhDsaError(e);
    }
  }
}

/** @internal */
export async function createVerifier(
  p: SlhDsaParams,
  pk: Uint8Array,
  opts?: SlhDsaVerifierOptions,
): Promise<SlhDsaVerifierInterface> {
  try {
    const { subtle, fallback } = routeOf(p, opts, "_verifier");
    assertBytes(pk, "pk");
    if (byteLengthOf(pk) !== pkSize(p)) throw new Error("invalid public key");
    const key = copyBytes(pk);
    if (key.byteLength !== pkSize(p)) throw new Error("invalid public key");
    const native = await importNativeKey(
      subtle,
      "raw-public",
      key,
      p.name,
      "verify",
      fallback === undefined,
    );
    if (!native) return need(p, fallback)._verifier(key);
    return new Verifier(p, native, key, fallback);
  } catch (e) {
    throw new SlhDsaError(e);
  }
}

class Verifier implements SlhDsaVerifierInterface {
  #p: SlhDsaParams;
  #native: NativeKey | undefined;
  #noContext = false;
  #key?: Uint8Array;
  #create?: SlhDsaVerifyFallback["_verifier"];
  #fallback?: SlhDsaVerifierInterface;

  constructor(
    p: SlhDsaParams,
    native: NativeKey,
    key: Uint8Array,
    fallback?: SlhDsaVerifyFallback,
  ) {
    this.#p = p;
    this.#native = native;
    if (fallback) {
      this.#create = fallback._verifier;
      this.#key = key;
    }
  }
  get alg(): string {
    return this.#p.name;
  }

  async verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): Promise<boolean> {
    try {
      const context = ownOption(opts, "context");
      assertBytes(sig, "sig");
      assertBytes(msg, "msg");
      const ctx = checkContext(context);
      if (byteLengthOf(sig) !== sigSize(this.#p)) return false;
      const native = this.#native;
      let failed = false;
      if (native && !(ctx.byteLength && this.#noContext)) {
        msg = copyBytes(msg);
        sig = copyBytes(sig);
        let valid: boolean | undefined;
        try {
          valid = await native.subtle.verify(
            nativeParams(this.#p.name, ctx),
            native.key,
            sig as Uint8Array<ArrayBuffer>,
            msg as Uint8Array<ArrayBuffer>,
          );
        } catch (e) {
          if (!this.#create && (e as Error)?.name === "NotSupportedError") {
            throw new Error(
              "Native verification is not available for these options: pass the option fallback",
            );
          }
          failed = true;
        }
        if (valid === true) return true;
        if (!this.#create) {
          if (valid === false) return false;
          throw new Error("the Web Cryptography API failed to verify");
        }
      }
      // Some runtimes return false for every non-empty context. Only
      // disable that route if the fallback accepts, or native verification threw.
      if (!this.#fallback) {
        this.#fallback = need(this.#p, this.#create)(this.#key!);
        this.#key = undefined;
      }
      const result = await this.#fallback.verify(sig, msg, { context: ctx });
      if (failed || result) {
        if (ctx.byteLength) this.#noContext = true;
        else this.#native = undefined;
      }
      return result;
    } catch (e) {
      throw new SlhDsaError(e);
    }
  }
}
