import {
  createHqc1Decapsulator,
  createHqc1Encapsulator,
  createHqc3Decapsulator,
  createHqc3Encapsulator,
  createHqc5Decapsulator,
  createHqc5Encapsulator,
  deriveHqc1KeyPair,
  deriveHqc3KeyPair,
  deriveHqc5KeyPair,
  generateHqc1Decapsulator,
  generateHqc1KeyPair,
  generateHqc3Decapsulator,
  generateHqc3KeyPair,
  generateHqc5Decapsulator,
  generateHqc5KeyPair,
  hqc1Decap,
  hqc1Encap,
  hqc1KeyGen,
  hqc3Decap,
  hqc3Encap,
  hqc3KeyGen,
  hqc5Decap,
  hqc5Encap,
  hqc5KeyGen,
  type HqcDecapsulatorInterface,
  type HqcEncapsulatorInterface,
} from "../mod.ts";
import { HQC_1, HQC_3, HQC_5, type HqcParams } from "../src/params.ts";

/**
 * A parameter set of HQC with its functions, and with the values of the HQC
 * specifications v5.1 (Tables 4, 6, 7, 8 and 9), which the tests check the
 * implementation against.
 */
export interface HqcTestParams {
  /** The name of the parameter set. */
  name: string;
  /** The directory of its test vectors. */
  dir: string;
  /** The parameter set of the implementation. */
  core: HqcParams;
  generateKeyPair(): Promise<[Uint8Array, Uint8Array]>;
  deriveKeyPair(seed: Uint8Array): Promise<[Uint8Array, Uint8Array]>;
  createEncapsulator(
    pk: Uint8Array,
    opts?: { forceFallback?: boolean },
  ): Promise<HqcEncapsulatorInterface>;
  createDecapsulator(
    sk: Uint8Array,
    opts?: { forceFallback?: boolean },
  ): Promise<HqcDecapsulatorInterface>;
  generateDecapsulator(
    opts?: { forceFallback?: boolean },
  ): Promise<[Uint8Array, HqcDecapsulatorInterface]>;
  n: number;
  n1: number;
  /** The multiplicity of the duplicated Reed-Muller code. */
  multiplicity: number;
  k1: number;
  t1: number;
  omega: number;
  omegaR: number;
  omegaE: number;
  maskN: number;
  rejectionThreshold: number;
  pkSize: number;
  skSize: number;
  ctSize: number;
  ssSize: number;
}

export const HQC_PARAMS: HqcTestParams[] = [
  {
    name: "HQC-1",
    dir: "hqc-1",
    core: HQC_1,
    generateKeyPair: () => generateHqc1KeyPair({ fallback: hqc1KeyGen }),
    deriveKeyPair: (seed) => deriveHqc1KeyPair(seed, { fallback: hqc1KeyGen }),
    createEncapsulator: (pk, opts) =>
      createHqc1Encapsulator(pk, withFallback(hqc1Encap, opts)),
    createDecapsulator: (sk, opts) =>
      createHqc1Decapsulator(sk, withFallback(hqc1Decap, opts)),
    generateDecapsulator: (opts) =>
      generateHqc1Decapsulator(withFallback(hqc1Decap, opts)),
    n: 17669,
    n1: 46,
    multiplicity: 3,
    k1: 16,
    t1: 15,
    omega: 67,
    omegaR: 76,
    omegaE: 76,
    maskN: 0x1f,
    rejectionThreshold: 16767881,
    pkSize: 2241,
    skSize: 32,
    ctSize: 4433,
    ssSize: 32,
  },
  {
    name: "HQC-3",
    dir: "hqc-3",
    core: HQC_3,
    generateKeyPair: () => generateHqc3KeyPair({ fallback: hqc3KeyGen }),
    deriveKeyPair: (seed) => deriveHqc3KeyPair(seed, { fallback: hqc3KeyGen }),
    createEncapsulator: (pk, opts) =>
      createHqc3Encapsulator(pk, withFallback(hqc3Encap, opts)),
    createDecapsulator: (sk, opts) =>
      createHqc3Decapsulator(sk, withFallback(hqc3Decap, opts)),
    generateDecapsulator: (opts) =>
      generateHqc3Decapsulator(withFallback(hqc3Decap, opts)),
    n: 35851,
    n1: 56,
    multiplicity: 5,
    k1: 24,
    t1: 16,
    omega: 101,
    omegaR: 114,
    omegaE: 114,
    maskN: 0x07,
    rejectionThreshold: 16742417,
    pkSize: 4514,
    skSize: 32,
    ctSize: 8978,
    ssSize: 32,
  },
  {
    name: "HQC-5",
    dir: "hqc-5",
    core: HQC_5,
    generateKeyPair: () => generateHqc5KeyPair({ fallback: hqc5KeyGen }),
    deriveKeyPair: (seed) => deriveHqc5KeyPair(seed, { fallback: hqc5KeyGen }),
    createEncapsulator: (pk, opts) =>
      createHqc5Encapsulator(pk, withFallback(hqc5Encap, opts)),
    createDecapsulator: (sk, opts) =>
      createHqc5Decapsulator(sk, withFallback(hqc5Decap, opts)),
    generateDecapsulator: (opts) =>
      generateHqc5Decapsulator(withFallback(hqc5Decap, opts)),
    n: 57637,
    n1: 90,
    multiplicity: 5,
    k1: 32,
    t1: 29,
    omega: 132,
    omegaR: 150,
    omegaE: 150,
    maskN: 0x1f,
    rejectionThreshold: 16772367,
    pkSize: 7237,
    skSize: 32,
    ctSize: 14421,
    ssSize: 32,
  },
];

// Preserve inherited options and getters when supplying the default test fallback.
function withFallback<F>(fallback: F, opts: { forceFallback?: boolean } = {}) {
  return Object.create(Object.getPrototypeOf(opts), {
    ...Object.getOwnPropertyDescriptors(opts),
    fallback: { value: fallback },
  }) as { fallback: F; forceFallback?: boolean };
}
