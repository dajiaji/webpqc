import { MlDsaError } from "./errors.ts";
import type {
  MlDsaKeyGenOptions,
  MlDsaSignerInterface,
  MlDsaSignerOptions,
  MlDsaSignFallback,
  MlDsaSignOptions,
  MlDsaVerifierInterface,
  MlDsaVerifierOptions,
  MlDsaVerifyFallback,
  MlDsaVerifyOptions,
} from "./interfaces.ts";
import {
  deriveNativePublicKey,
  generateNativeKeyPair,
  importNativeKey,
  type NativeKey,
  nativeParams,
  nativeSubtle,
  useNativeContext,
} from "./native.ts";
import {
  type MlDsaParams,
  pkSize,
  SEED_SIZE,
  sigSize,
  skSize,
} from "./params.ts";
import {
  assertBytes,
  byteLengthOf,
  checkContext,
  copyBytes,
  copySeed,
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
  p: MlDsaParams,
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

function unavailable(p: MlDsaParams, option?: string): Error {
  const suffix = option ? ` with ${option}` : "";
  return new Error(
    `${p.name} of the Web Cryptography API is not available${suffix}: pass the option fallback`,
  );
}

/** The fallback, which the operation cannot do without. */
function need<F>(p: MlDsaParams, fallback: F | undefined, option?: string): F {
  if (fallback === undefined) throw unavailable(p, option);
  return fallback;
}

/** @internal */
export async function generate(
  p: MlDsaParams,
  opts?: MlDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  try {
    const { subtle, fallback } = routeOf(p, opts, "_generateKeyPair");
    const pair = await generateNativeKeyPair(
      subtle,
      p.name,
      pkSize(p),
      SEED_SIZE,
    );
    return pair ?? await need(p, fallback)._generateKeyPair();
  } catch (e) {
    throw new MlDsaError(e);
  }
}

/** @internal */
export async function derive(
  p: MlDsaParams,
  seed: Uint8Array,
  opts?: MlDsaKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  let key: Uint8Array | undefined;
  try {
    const { subtle, fallback } = routeOf(p, opts, "_deriveKeyPair");
    key = copySeed(seed);
    const pk = await deriveNativePublicKey(subtle, p.name, key, pkSize(p));
    if (pk === undefined) return await need(p, fallback)._deriveKeyPair(key);
    const pair: [Uint8Array, Uint8Array] = [pk, key];
    key = undefined;
    return pair;
  } catch (e) {
    throw new MlDsaError(e);
  } finally {
    key?.fill(0);
  }
}

/** @internal */
export async function createSigner(
  p: MlDsaParams,
  sk: Uint8Array,
  opts?: MlDsaSignerOptions,
): Promise<MlDsaSignerInterface> {
  let key: Uint8Array | undefined;
  try {
    const { subtle, fallback } = routeOf(p, opts, "_signer");
    assertBytes(sk, "sk");
    const size = byteLengthOf(sk);
    if (size !== skSize(p) && size !== SEED_SIZE) {
      throw new Error("invalid private key");
    }
    key = copyBytes(sk);
    if (key.byteLength !== size) throw new Error("invalid private key");
    if (size !== SEED_SIZE) {
      return need(p, fallback, "an expanded private key")._signer(key);
    }
    const native = await importNativeKey(
      subtle,
      "raw-seed",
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
    throw new MlDsaError(e);
  } finally {
    key?.fill(0);
  }
}

class Signer implements MlDsaSignerInterface {
  #p: MlDsaParams;
  #native: NativeKey | undefined;
  #supportsContext = useNativeContext();
  #destroyed = false;
  #key?: Uint8Array;
  #create?: MlDsaSignFallback["_signer"];
  #fallback?: MlDsaSignerInterface;

  constructor(
    p: MlDsaParams,
    native: NativeKey,
    key: Uint8Array,
    fallback?: MlDsaSignFallback,
  ) {
    this.#p = p;
    this.#native = native;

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

  #software(reason?: string): MlDsaSignerInterface {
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

  async sign(msg: Uint8Array, opts?: MlDsaSignOptions): Promise<Uint8Array> {
    try {
      // Read all getters before checking the key or the caller's buffers.
      const context = ownOption(opts, "context");
      const seed = ownOption(opts, "seed");

      if (this.#destroyed) throw new Error("the signer has been destroyed");
      assertBytes(msg, "msg");
      const ctx = checkContext(context);
      if (seed !== undefined) {
        // The TypeScript signer consumes the supplied randomness synchronously.
        return this.#software("a seed").sign(msg, {
          context: ctx,
          seed,
        });
      }
      const native = this.#native;
      if (native && (!ctx.byteLength || this.#supportsContext)) {
        msg = copyBytes(msg);
        try {
          const sig = new Uint8Array(
            await native.subtle.sign(
              nativeParams(this.#p.name, ctx),
              native.key,
              msg as Uint8Array<ArrayBuffer>,
            ),
          );
          if (sig.byteLength === sigSize(this.#p)) return sig;
        } catch (e) {
          if (!this.#create && (e as Error)?.name === "NotSupportedError") {
            throw unavailable(this.#p, "these options");
          }
        }
        if (!this.#create) {
          throw new Error("the Web Cryptography API failed to sign");
        }
        if (ctx.byteLength) this.#supportsContext = false;
        else this.#native = undefined;
      }
      return this.#software(ctx.byteLength ? "a non-empty context" : undefined)
        .sign(msg, { context: ctx });
    } catch (e) {
      throw new MlDsaError(e);
    }
  }
}

/** @internal */
export async function createVerifier(
  p: MlDsaParams,
  pk: Uint8Array,
  opts?: MlDsaVerifierOptions,
): Promise<MlDsaVerifierInterface> {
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
    throw new MlDsaError(e);
  }
}

class Verifier implements MlDsaVerifierInterface {
  #p: MlDsaParams;
  #native: NativeKey | undefined;
  #supportsContext = useNativeContext();
  #key?: Uint8Array;
  #create?: MlDsaVerifyFallback["_verifier"];
  #fallback?: MlDsaVerifierInterface;

  constructor(
    p: MlDsaParams,
    native: NativeKey,
    key: Uint8Array,
    fallback?: MlDsaVerifyFallback,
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
    opts?: MlDsaVerifyOptions,
  ): Promise<boolean> {
    try {
      const context = ownOption(opts, "context");
      assertBytes(sig, "sig");
      assertBytes(msg, "msg");
      const ctx = checkContext(context);
      if (ctx.byteLength && !this.#supportsContext && !this.#create) {
        throw unavailable(this.#p, "a non-empty context");
      }
      if (byteLengthOf(sig) !== sigSize(this.#p)) return false;
      const native = this.#native;
      let failed = false;
      if (native && (!ctx.byteLength || this.#supportsContext)) {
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
            throw unavailable(this.#p, "these options");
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
        if (ctx.byteLength) this.#supportsContext = false;
        else this.#native = undefined;
      }
      return result;
    } catch (e) {
      throw new MlDsaError(e);
    }
  }
}
