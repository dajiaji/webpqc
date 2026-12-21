import {
  createMlDsa44Signer,
  createMlDsa44Verifier,
  createMlDsa65Signer,
  createMlDsa65Verifier,
  createMlDsa87Signer,
  createMlDsa87Verifier,
  deriveMlDsa44KeyPair,
  deriveMlDsa65KeyPair,
  deriveMlDsa87KeyPair,
  expandMlDsa44PrivateKey,
  expandMlDsa65PrivateKey,
  expandMlDsa87PrivateKey,
  generateMlDsa44KeyPair,
  generateMlDsa65KeyPair,
  generateMlDsa87KeyPair,
  mlDsa44KeyGen,
  mlDsa44Sign,
  mlDsa44Verify,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
  mlDsa87KeyGen,
  mlDsa87Sign,
  mlDsa87Verify,
  type MlDsaSignerInterface,
  type MlDsaVerifierInterface,
} from "../mod.ts";
import { Keccak } from "../src/deps.ts";
import { MlDsaSigner } from "../src/mlDsaSigner.ts";
import { MlDsaVerifier } from "../src/mlDsaVerifier.ts";
import { ML_DSA_44, ML_DSA_65, ML_DSA_87 } from "../src/params.ts";

declare const Deno: undefined;
export const isDeno = () => typeof Deno !== "undefined";

export function testVectorPath(): string {
  if (isDeno()) {
    return "./test/vectors";
  }
  return "../../../packages/mldsa/test/vectors";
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

export function bytesToHex(v: Uint8Array): string {
  return [...v].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** The parameter sets, by the name the test vectors use. */
export const PARAMETER_SETS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;

export type ParameterSet = typeof PARAMETER_SETS[number];

/** The functions and the sizes in octets of a parameter set. */
export interface MlDsaSuite {
  readonly name: ParameterSet;
  readonly pk: number;
  /** The size of the private key in the expanded form. */
  readonly sk: number;
  readonly sig: number;
  generateKeyPair(
    opts?: { forceFallback?: boolean },
  ): Promise<[Uint8Array, Uint8Array]>;
  deriveKeyPair(seed: Uint8Array): Promise<[Uint8Array, Uint8Array]>;
  expandPrivateKey(seed: Uint8Array): Promise<Uint8Array>;
  createSigner(
    sk: Uint8Array,
    opts?: { forceFallback?: boolean },
  ): Promise<MlDsaSignerInterface>;
  /**
   * Creates the implementation of a signer, which createSigner() hides:
   * the tests of the internal interfaces of FIPS 204, and of what an
   * operation leaves behind, need it.
   */
  createInternalSigner(
    sk: Uint8Array,
  ): Promise<MlDsaSignerInterface>;
  createVerifier(
    pk: Uint8Array,
    opts?: { forceFallback?: boolean },
  ): Promise<MlDsaVerifierInterface>;
  /**
   * Creates the implementation of a verifier, which createVerifier() hides
   * as well: see createInternalSigner().
   */
  createInternalVerifier(
    pk: Uint8Array,
  ): Promise<MlDsaVerifierInterface>;
}

export const SUITES: Record<ParameterSet, MlDsaSuite> = {
  "ML-DSA-44": {
    name: "ML-DSA-44",
    pk: 1312,
    sk: 2560,
    sig: 2420,
    generateKeyPair: (opts) =>
      generateMlDsa44KeyPair(withFallback(opts, mlDsa44KeyGen)),
    deriveKeyPair: (seed) =>
      deriveMlDsa44KeyPair(seed, {
        fallback: mlDsa44KeyGen,
        forceFallback: true,
      }),
    expandPrivateKey: expandMlDsa44PrivateKey,
    createSigner: (sk, opts) =>
      createMlDsa44Signer(sk, withFallback(opts, mlDsa44Sign)),
    createInternalSigner: (sk) =>
      Promise.resolve(MlDsaSigner._create(ML_DSA_44, sk)),
    createVerifier: (pk, opts) =>
      createMlDsa44Verifier(pk, withFallback(opts, mlDsa44Verify)),
    createInternalVerifier: (pk) =>
      Promise.resolve(MlDsaVerifier._create(ML_DSA_44, pk)),
  },
  "ML-DSA-65": {
    name: "ML-DSA-65",
    pk: 1952,
    sk: 4032,
    sig: 3309,
    generateKeyPair: (opts) =>
      generateMlDsa65KeyPair(withFallback(opts, mlDsa65KeyGen)),
    deriveKeyPair: (seed) =>
      deriveMlDsa65KeyPair(seed, {
        fallback: mlDsa65KeyGen,
        forceFallback: true,
      }),
    expandPrivateKey: expandMlDsa65PrivateKey,
    createSigner: (sk, opts) =>
      createMlDsa65Signer(sk, withFallback(opts, mlDsa65Sign)),
    createInternalSigner: (sk) =>
      Promise.resolve(MlDsaSigner._create(ML_DSA_65, sk)),
    createVerifier: (pk, opts) =>
      createMlDsa65Verifier(pk, withFallback(opts, mlDsa65Verify)),
    createInternalVerifier: (pk) =>
      Promise.resolve(MlDsaVerifier._create(ML_DSA_65, pk)),
  },
  "ML-DSA-87": {
    name: "ML-DSA-87",
    pk: 2592,
    sk: 4896,
    sig: 4627,
    generateKeyPair: (opts) =>
      generateMlDsa87KeyPair(withFallback(opts, mlDsa87KeyGen)),
    deriveKeyPair: (seed) =>
      deriveMlDsa87KeyPair(seed, {
        fallback: mlDsa87KeyGen,
        forceFallback: true,
      }),
    expandPrivateKey: expandMlDsa87PrivateKey,
    createSigner: (sk, opts) =>
      createMlDsa87Signer(sk, withFallback(opts, mlDsa87Sign)),
    createInternalSigner: (sk) =>
      Promise.resolve(MlDsaSigner._create(ML_DSA_87, sk)),
    createVerifier: (pk, opts) =>
      createMlDsa87Verifier(pk, withFallback(opts, mlDsa87Verify)),
    createInternalVerifier: (pk) =>
      Promise.resolve(MlDsaVerifier._create(ML_DSA_87, pk)),
  },
};

export function getSuite(name: string): MlDsaSuite {
  const suite = SUITES[name as ParameterSet];
  if (suite === undefined) {
    throw new Error(`unknown parameter set: ${name}`);
  }
  return suite;
}

// The internal interfaces of FIPS 204, which the test vectors for
// ML-DSA.Sign_internal / ML-DSA.Verify_internal need. They are not exposed
// by the package, so the tests reach into the instances.

/** The non-public members of an instance. */
// deno-lint-ignore no-explicit-any
export const internals = (v: unknown): any => v;

// H: SHAKE256 over the concatenation of `inputs`, with a 64-octet output.
function h64(...inputs: Uint8Array[]): Uint8Array {
  const h = new Keccak(136, 0x1f, 64, true);
  for (const input of inputs) h.updateUnsafe(input);
  return h.writeIntoUnsafe(new Uint8Array(64));
}

/** ML-DSA.Sign_internal with an externally computed mu. */
export function signMu(
  signer: MlDsaSignerInterface,
  mu: Uint8Array,
  rnd: Uint8Array,
): Uint8Array {
  return internals(signer)._signMu(mu, rnd);
}

/**
 * ML-DSA.Sign_internal for a formatted message M'. A signer gives no access
 * to the private key which it holds, so tr is computed from the public key.
 */
export function signInternal(
  signer: MlDsaSignerInterface,
  pk: Uint8Array,
  mPrime: Uint8Array,
  rnd: Uint8Array,
): Uint8Array {
  // tr = H(pk, 64), mu = H(tr || M', 64)
  return signMu(signer, h64(h64(pk), mPrime), rnd);
}

/**
 * ML-DSA.Verify_internal with an externally computed mu. The verifier is
 * the implementation of one: see createInternalVerifier().
 */
export function verifyMu(
  verifier: MlDsaVerifierInterface,
  sig: Uint8Array,
  mu: Uint8Array,
): boolean {
  try {
    return internals(verifier)._verifyMu(mu, sig);
  } finally {
    // _verifyMu leaves the cleanup to its caller, as verify() does it
    internals(verifier)._zeroHashes();
  }
}

/** ML-DSA.Verify_internal for a formatted message M'. */
export function verifyInternal(
  verifier: MlDsaVerifierInterface,
  sig: Uint8Array,
  mPrime: Uint8Array,
): boolean {
  // A verifier which delegates to the Web Cryptography API has not decoded
  // the key, which tr is of, before it verifies by itself.
  return verifyMu(verifier, sig, h64(internals(verifier)._tr, mPrime));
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
