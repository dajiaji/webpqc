import * as mod from "../mod.ts";
import type {
  SlhDsaSignerInterface,
  SlhDsaSignOptions,
  SlhDsaVerifierInterface,
  SlhDsaVerifyOptions,
} from "../mod.ts";
import { SlhDsaError } from "../src/errors.ts";
import type { SlhDsaHashClass, SlhDsaSignHash } from "../src/hash.ts";
import {
  SLH_DSA_SHA2_128F,
  SLH_DSA_SHA2_128S,
  SLH_DSA_SHA2_192F,
  SLH_DSA_SHA2_192S,
  SLH_DSA_SHA2_256F,
  SLH_DSA_SHA2_256S,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
  type SlhDsaParams,
} from "../src/params.ts";
import { Sha2SignHash, Sha2SignHash512 } from "../src/sha2SignHash.ts";
import { ShakeHash } from "../src/shakeHash.ts";
import { deriveKeyPair, generateKeyPair } from "../src/slhDsaKeyGen.ts";
import { SlhDsaSigner } from "../src/slhDsaSigner.ts";
import { SlhDsaVerifier } from "../src/slhDsaVerifier.ts";

declare const Deno: undefined;
const isDeno = () => typeof Deno !== "undefined";

export function testVectorPath(): string {
  if (isDeno()) {
    return "./test/vectors";
  }
  return "../../../packages/slhdsa/test/vectors";
}

export function hexToBytes(v: string): Uint8Array {
  if (v.length % 2 !== 0 || /[^\da-f]/i.test(v)) {
    throw new Error("Not hex string.");
  }
  const res = new Uint8Array(v.length / 2);
  for (let i = 0; i < res.length; i++) {
    res[i] = parseInt(v.substring(2 * i, 2 * i + 2), 16);
  }
  return res;
}

type KeyPair = [Uint8Array, Uint8Array];

/** The functions of a parameter set which the package exports. */
export interface SlhDsaFunctions<
  S extends SlhDsaSignerInterface = SlhDsaSignerInterface,
  V extends SlhDsaVerifierInterface = SlhDsaVerifierInterface,
> {
  generateKeyPair(opts?: { forceFallback?: boolean }): Promise<KeyPair>;
  deriveKeyPair(seed: Uint8Array): Promise<KeyPair>;
  createSigner(sk: Uint8Array, opts?: { forceFallback?: boolean }): Promise<S>;
  createVerifier(
    pk: Uint8Array,
    opts?: { forceFallback?: boolean },
  ): Promise<V>;
}

/**
 * The functions of a parameter set, with `sign` and `verify` for the tests
 * which use a key only once: they create a signer or a verifier for the key
 * given, and the signer is destroyed afterwards.
 */
export interface SlhDsaSuite<
  S extends SlhDsaSignerInterface = SlhDsaSignerInterface,
  V extends SlhDsaVerifierInterface = SlhDsaVerifierInterface,
> extends SlhDsaFunctions<S, V> {
  sign(
    sk: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaSignOptions,
  ): Promise<Uint8Array>;
  verify(
    pk: Uint8Array,
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): Promise<boolean>;
}

export function createSuite<
  S extends SlhDsaSignerInterface,
  V extends SlhDsaVerifierInterface,
>(fns: SlhDsaFunctions<S, V>): SlhDsaSuite<S, V> {
  return {
    generateKeyPair: (opts) => fns.generateKeyPair(opts),
    deriveKeyPair: (seed) => fns.deriveKeyPair(seed),
    createSigner: (sk, opts) => fns.createSigner(sk, opts),
    createVerifier: (pk, opts) => fns.createVerifier(pk, opts),
    sign: async (sk, msg, opts) => {
      const signer = await fns.createSigner(sk);
      try {
        return await signer.sign(msg, opts);
      } finally {
        signer.destroy();
      }
    },
    verify: async (pk, sig, msg, opts) => {
      const verifier = await fns.createVerifier(pk);
      return await verifier.verify(sig, msg, opts);
    },
  };
}

/**
 * A signer with the internal interface of FIPS 205 exposed, which the test
 * vectors for slh_sign_internal need.
 */
export class TestableSigner extends SlhDsaSigner {
  // PK.seed, which is public: a signer gives no access to the private key
  // which it holds, of which it is a part.
  #pkSeed: Uint8Array = new Uint8Array(0);

  static create(
    params: SlhDsaParams,
    Hash: SlhDsaHashClass<SlhDsaSignHash>,
    sk: Uint8Array,
  ): TestableSigner {
    try {
      const signer = new TestableSigner(params, Hash, globalThis.crypto);
      signer._importKey(sk);
      signer.#pkSeed = sk.slice(2 * params.n, 3 * params.n);
      return signer;
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    }
  }

  /**
   * slh_sign_internal for a message M. `addrnd` is absent for the
   * deterministic variant.
   */
  signInternal(msg: Uint8Array, addrnd?: Uint8Array): Uint8Array {
    try {
      // PK.seed is used in place of addrnd for the deterministic variant
      const optRand = addrnd ?? this.#pkSeed;
      return this._signInternal([msg], optRand);
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      // _signInternal leaves the cleanup to its caller, as sign() does it
      this._zero();
    }
  }
}

/**
 * A verifier with the internal interface of FIPS 205 exposed, which the test
 * vectors for slh_verify_internal need.
 */
export class TestableVerifier extends SlhDsaVerifier {
  static create(
    params: SlhDsaParams,
    Hash: SlhDsaHashClass,
    pk: Uint8Array,
  ): TestableVerifier {
    try {
      const verifier = new TestableVerifier(params, Hash);
      verifier._importKey(pk);
      return verifier;
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    }
  }

  /** slh_verify_internal for a message M. */
  verifyInternal(sig: Uint8Array, msg: Uint8Array): boolean {
    try {
      return this._verifyInternal(sig, [msg]);
    } finally {
      // _verifyInternal leaves the cleanup to its caller, as verify() does it
      this._zero();
    }
  }
}

/**
 * SLH-DSA with the internal interfaces of FIPS 205 exposed, for the tests
 * which use a key only once.
 */
export interface TestableSlhDsa
  extends SlhDsaSuite<TestableSigner, TestableVerifier> {
  /**
   * slh_sign_internal for a message M. `addrnd` is absent for the
   * deterministic variant.
   */
  signInternal(
    sk: Uint8Array,
    msg: Uint8Array,
    addrnd?: Uint8Array,
  ): Uint8Array;
  /** slh_verify_internal for a message M. */
  verifyInternal(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array): boolean;
}

/** The parameter sets, by the name the test vectors use. */
export const PARAMETER_SETS = [
  "SLH-DSA-SHAKE-128s",
  "SLH-DSA-SHAKE-128f",
  "SLH-DSA-SHAKE-192s",
  "SLH-DSA-SHAKE-192f",
  "SLH-DSA-SHAKE-256s",
  "SLH-DSA-SHAKE-256f",
  "SLH-DSA-SHA2-128s",
  "SLH-DSA-SHA2-128f",
  "SLH-DSA-SHA2-192s",
  "SLH-DSA-SHA2-192f",
  "SLH-DSA-SHA2-256s",
  "SLH-DSA-SHA2-256f",
] as const;

export type ParameterSet = typeof PARAMETER_SETS[number];

// A parameter set with the class of its hash functions. The one with
// PRF_msg, which a signer needs, is given to all, as it has the others.
const PARAMS: Record<
  string,
  [SlhDsaParams, SlhDsaHashClass<SlhDsaSignHash>]
> = {
  "SLH-DSA-SHAKE-128s": [SLH_DSA_SHAKE_128S, ShakeHash],
  "SLH-DSA-SHAKE-128f": [SLH_DSA_SHAKE_128F, ShakeHash],
  "SLH-DSA-SHAKE-192s": [SLH_DSA_SHAKE_192S, ShakeHash],
  "SLH-DSA-SHAKE-192f": [SLH_DSA_SHAKE_192F, ShakeHash],
  "SLH-DSA-SHAKE-256s": [SLH_DSA_SHAKE_256S, ShakeHash],
  "SLH-DSA-SHAKE-256f": [SLH_DSA_SHAKE_256F, ShakeHash],
  "SLH-DSA-SHA2-128s": [SLH_DSA_SHA2_128S, Sha2SignHash],
  "SLH-DSA-SHA2-128f": [SLH_DSA_SHA2_128F, Sha2SignHash],
  "SLH-DSA-SHA2-192s": [SLH_DSA_SHA2_192S, Sha2SignHash512],
  "SLH-DSA-SHA2-192f": [SLH_DSA_SHA2_192F, Sha2SignHash512],
  "SLH-DSA-SHA2-256s": [SLH_DSA_SHA2_256S, Sha2SignHash512],
  "SLH-DSA-SHA2-256f": [SLH_DSA_SHA2_256F, Sha2SignHash512],
};

function paramsOf(
  name: string,
): [SlhDsaParams, SlhDsaHashClass<SlhDsaSignHash>] {
  const params = PARAMS[name];
  if (params === undefined) {
    throw new Error(`unknown parameter set: ${name}`);
  }
  return params;
}

export function createTestableSlhDsa(name: string): TestableSlhDsa {
  const [params, Hash] = paramsOf(name);
  return {
    ...createSuite({
      // by this implementation, which the suite is for
      generateKeyPair: () => generateKeyPair(params, Hash),
      deriveKeyPair: (seed) => deriveKeyPair(params, Hash, seed),
      // deno-lint-ignore require-await
      createSigner: async (sk) => TestableSigner.create(params, Hash, sk),
      // deno-lint-ignore require-await
      createVerifier: async (pk) => TestableVerifier.create(params, Hash, pk),
    }),
    signInternal: (sk, msg, addrnd) => {
      const signer = TestableSigner.create(params, Hash, sk);
      try {
        return signer.signInternal(msg, addrnd);
      } finally {
        signer.destroy();
      }
    },
    verifyInternal: (pk, sig, msg) =>
      TestableVerifier.create(params, Hash, pk).verifyInternal(sig, msg),
  };
}

/**
 * Runs a function, and returns what it gives with the Uint8Array instances
 * which are allocated meanwhile.
 */
export async function recordArrays<T>(
  run: () => Promise<T>,
): Promise<[T, Uint8Array[]]> {
  const allocated: Uint8Array[] = [];
  const original = globalThis.Uint8Array;
  class Recorded extends original {
    // deno-lint-ignore no-explicit-any
    constructor(...args: any[]) {
      super(...(args as [number]));
      allocated.push(this);
    }
  }
  let result: T;
  try {
    // deno-lint-ignore no-explicit-any
    (globalThis as any).Uint8Array = Recorded;
    result = await run();
  } finally {
    globalThis.Uint8Array = original;
  }
  return [result, allocated];
}

/**
 * Creates a signer, and returns it with the arrays in which it holds the
 * private key `sk`.
 *
 * A signer gives no access to the private key which it holds, so the arrays
 * which are allocated while it is created are recorded: the ones which have
 * the key afterwards are what the signer holds.
 */
export async function createRecorded<T>(
  sk: Uint8Array,
  create: () => Promise<T>,
): Promise<[T, Uint8Array[]]> {
  const [created, allocated] = await recordArrays(create);
  const held = allocated.filter((x) =>
    x.length === sk.length && x.every((v, i) => v === sk[i])
  );
  if (held.length === 0) {
    throw new Error("no array has the private key");
  }
  return [created, held];
}

/**
 * Creates the implementation of a signer, which the functions of the
 * package hide: the tests of what an operation leaves behind, and of what
 * runs inside sign(), need it.
 *
 * @param set The parameter set: "SHAKE-128s", "SHA2-128f", ...
 */
export function createInternalSigner(
  set: string,
  sk: Uint8Array,
): Promise<SlhDsaSigner> {
  const [params, Hash] = paramsOf(`SLH-DSA-${set}`);
  return Promise.resolve(SlhDsaSigner._create(params, Hash, sk));
}

/** Pair each exported function with its fallback for cross-runtime tests. */
export function functionsOf(name: string) {
  const prefix = name[0].toLowerCase() + name.slice(1);
  const generate =
    mod[`generate${name}KeyPair` as "generateSlhDsaShake128fKeyPair"];
  const derive = mod[`derive${name}KeyPair` as "deriveSlhDsaShake128fKeyPair"];
  const sign = mod[`create${name}Signer` as "createSlhDsaShake128fSigner"];
  const verify =
    mod[`create${name}Verifier` as "createSlhDsaShake128fVerifier"];
  const keyGen = mod[`${prefix}KeyGen` as "slhDsaShake128fKeyGen"];
  const signing = mod[`${prefix}Sign` as "slhDsaShake128fSign"];
  const verification = mod[`${prefix}Verify` as "slhDsaShake128fVerify"];
  const fns: SlhDsaFunctions = {
    generateKeyPair: (opts) => generate(withFallback(opts, keyGen)),
    deriveKeyPair: derive,
    createSigner: (sk, opts) => sign(sk, withFallback(opts, signing)),
    createVerifier: (pk, opts) => verify(pk, withFallback(opts, verification)),
  };
  return { ...fns, sign, verify, signing, verification };
}

// Keep the caller's prototype so inherited options reach the package under test.
function withFallback<F>(
  opts: { forceFallback?: boolean } | undefined,
  fallback: F,
) {
  return Object.setPrototypeOf(
    { fallback, ...opts },
    Object.getPrototypeOf(opts ?? {}),
  ) as { fallback: F; forceFallback?: boolean };
}
