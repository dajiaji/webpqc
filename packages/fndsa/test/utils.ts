import {
  createFnDsa1024Signer,
  createFnDsa1024Verifier,
  createFnDsa512Signer,
  createFnDsa512Verifier,
  deriveFnDsa1024KeyPair,
  deriveFnDsa512KeyPair,
  fnDsa1024KeyGen,
  fnDsa1024Sign,
  fnDsa1024Verify,
  fnDsa512KeyGen,
  fnDsa512Sign,
  fnDsa512Verify,
  type FnDsaSignerInterface,
  type FnDsaVerifierInterface,
  generateFnDsa1024KeyPair,
  generateFnDsa512KeyPair,
} from "../mod.ts";

declare const Deno: undefined;
const isDeno = () => typeof Deno !== "undefined";

export function testVectorPath(): string {
  if (isDeno()) {
    return "./test/vectors";
  }
  return "../../../packages/fndsa/test/vectors";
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

export function concat(...arrays: Uint8Array[]): Uint8Array {
  const res = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0));
  let offset = 0;
  for (const a of arrays) {
    res.set(a, offset);
    offset += a.length;
  }
  return res;
}

/** Parses a response file of the KAT generator of NIST: "label = hex". */
export function parseKAT(data: string): { [label: string]: Uint8Array[] } {
  const res: { [label: string]: Uint8Array[] } = {};
  for (const line of data.split("\n")) {
    const m = /^(seed|msg|pk|sk|sm) = ([\da-fA-F]*)\s*$/.exec(line);
    if (m === null) continue;
    (res[m[1]] ??= []).push(hexToBytes(m[2]));
  }
  return res;
}

/** The functions and the sizes in octets of a parameter set. */
export interface FnDsaSuite {
  readonly name: string;
  /** The file of the KAT values. */
  readonly kat: string;
  /** The signatures of the vectors which fit in the fixed size. */
  readonly katPadded: number;
  readonly logn: number;
  readonly pk: number;
  readonly sk: number;
  readonly sig: number;
  generateKeyPair(): Promise<[Uint8Array, Uint8Array]>;
  deriveKeyPair(seed: Uint8Array): Promise<[Uint8Array, Uint8Array]>;
  createSigner(
    sk: Uint8Array,
    opts?: { forceFallback?: boolean },
  ): Promise<FnDsaSignerInterface>;
  createVerifier(
    pk: Uint8Array,
    opts?: { forceFallback?: boolean },
  ): Promise<FnDsaVerifierInterface>;
}

export const FN_DSA_512: FnDsaSuite = {
  name: "FN-DSA-512",
  kat: "falcon512-KAT.rsp",
  katPadded: 100,
  logn: 9,
  pk: 897,
  sk: 1281,
  sig: 666,
  generateKeyPair: () => generateFnDsa512KeyPair({ fallback: fnDsa512KeyGen }),
  deriveKeyPair: (seed) =>
    deriveFnDsa512KeyPair(seed, { fallback: fnDsa512KeyGen }),
  createSigner: (sk, opts) =>
    createFnDsa512Signer(sk, withFallback(fnDsa512Sign, opts)),
  createVerifier: (pk, opts) =>
    createFnDsa512Verifier(pk, withFallback(fnDsa512Verify, opts)),
};

export const FN_DSA_1024: FnDsaSuite = {
  name: "FN-DSA-1024",
  kat: "falcon1024-KAT.rsp",
  katPadded: 99,
  logn: 10,
  pk: 1793,
  sk: 2305,
  sig: 1280,
  generateKeyPair: () =>
    generateFnDsa1024KeyPair({ fallback: fnDsa1024KeyGen }),
  deriveKeyPair: (seed) =>
    deriveFnDsa1024KeyPair(seed, { fallback: fnDsa1024KeyGen }),
  createSigner: (sk, opts) =>
    createFnDsa1024Signer(sk, withFallback(fnDsa1024Sign, opts)),
  createVerifier: (pk, opts) =>
    createFnDsa1024Verifier(pk, withFallback(fnDsa1024Verify, opts)),
};

export const SUITES: readonly FnDsaSuite[] = [FN_DSA_512, FN_DSA_1024];

// Preserve inherited options and getters when supplying the default test fallback.
function withFallback<F>(fallback: F, opts: { forceFallback?: boolean } = {}) {
  return Object.create(Object.getPrototypeOf(opts), {
    ...Object.getOwnPropertyDescriptors(opts),
    fallback: { value: fallback },
  }) as { fallback: F; forceFallback?: boolean };
}
