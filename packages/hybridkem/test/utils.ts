import { createHash } from "node:crypto";

import {
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem1024KeyPair,
  deriveMlKem768KeyPair,
  mlKem1024Decap,
  mlKem1024Encap,
  mlKem1024KeyGen,
  mlKem768Decap,
  mlKem768Encap,
  mlKem768KeyGen,
  type MlKemDecapFallback,
  type MlKemDecapsulatorOptions,
  type MlKemEncapFallback,
  type MlKemEncapsulatorOptions,
  type MlKemKeyGenFallback,
  type MlKemKeyGenOptions,
} from "@webpqc/mlkem";

import {
  type CreateKemDecapsulator,
  type CreateKemEncapsulator,
  createMlKem1024P384Decapsulator,
  createMlKem1024P384Encapsulator,
  createMlKem768P256Decapsulator,
  createMlKem768P256Encapsulator,
  createMlKem768X25519Decapsulator,
  createMlKem768X25519Encapsulator,
  createP256Decapsulator,
  createP256Encapsulator,
  createP384Decapsulator,
  createP384Encapsulator,
  type CreateTraditionalDecapsulator,
  type CreateTraditionalEncapsulator,
  createX25519Decapsulator,
  createX25519Encapsulator,
  type DeriveKemKeyPair,
  deriveMlKem1024P384KeyPair,
  deriveMlKem768P256KeyPair,
  deriveMlKem768X25519KeyPair,
  deriveP256KeyPair,
  deriveP384KeyPair,
  type DeriveTraditionalKeyPair,
  deriveX25519KeyPair,
  generateMlKem1024P384KeyPair,
  generateMlKem768P256KeyPair,
  generateMlKem768X25519KeyPair,
  hybridKemDecap,
  type HybridKemDecapsulatorInterface,
  type HybridKemDecapsulatorOptions,
  hybridKemEncap,
  type HybridKemEncapsulatorInterface,
  type HybridKemEncapsulatorOptions,
  hybridKemKeyGen,
  type HybridKemKeyGenOptions,
  x25519,
  type X25519Options,
} from "../mod.ts";

// Not the one of dnt, which is there on Node.js too: the vectors are read in
// ./vectors.ts, which uses it.
declare const Deno: undefined;
const isDeno = () => typeof Deno !== "undefined";

export function testVectorPath(): string {
  if (isDeno()) {
    return "./test/vectors";
  }
  return "../../../packages/hybridkem/test/vectors";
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
  return Array.from(v, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** SHAKE256 of another implementation: the one of the runtime. */
export function shake256(data: Uint8Array, size: number): Uint8Array {
  return new Uint8Array(
    createHash("shake256", { outputLength: size }).update(data).digest(),
  );
}

/** SHA3-256 of another implementation: the one of the runtime. */
export function sha3_256(...data: Uint8Array[]): Uint8Array {
  const h = createHash("sha3-256");
  for (const d of data) h.update(d);
  return new Uint8Array(h.digest());
}

/**
 * How the functions of a hybrid KEM are called in a test: with the fallback
 * of its components, each of which has its own in TypeScript if there is
 * one, unless the mode says otherwise.
 */
export interface Mode {
  /** false for no fallback: the hybrid KEM of the Web Cryptography API alone. */
  readonly fallback?: false;
  /** The option `forceFallback` of the function of the hybrid KEM. */
  readonly force?: boolean;
  /**
   * ML-KEM: "forced" for the one in TypeScript always, and "native" for the
   * one of the Web Cryptography API alone.
   */
  readonly pq?: "forced" | "native";
  /** The traditional component, likewise: X25519 only has a fallback. */
  readonly t?: "forced" | "native";
}

/** The functions of a hybrid KEM, as the package exports them. */
export interface HybridKemFunctions {
  generate(opts?: HybridKemKeyGenOptions): Promise<[Uint8Array, Uint8Array]>;
  derive(
    seed: Uint8Array,
    opts?: HybridKemKeyGenOptions,
  ): Promise<[Uint8Array, Uint8Array]>;
  createEncapsulator(
    pk: Uint8Array,
    opts?: HybridKemEncapsulatorOptions,
  ): Promise<HybridKemEncapsulatorInterface>;
  createDecapsulator(
    sk: Uint8Array,
    opts?: HybridKemDecapsulatorOptions,
  ): Promise<HybridKemDecapsulatorInterface>;
}

/** The functions of ML-KEM of a parameter set, and their fallbacks. */
export interface MlKem {
  derive: DeriveKemKeyPair<MlKemKeyGenOptions>;
  createEncapsulator: CreateKemEncapsulator<MlKemEncapsulatorOptions>;
  createDecapsulator: CreateKemDecapsulator<MlKemDecapsulatorOptions>;
  keyGen: MlKemKeyGenFallback;
  encap: MlKemEncapFallback;
  decap: MlKemDecapFallback;
}

/** A hybrid KEM, and what the specifications say about it. */
export interface Suite {
  /** The name in the Web Cryptography API. */
  name: string;
  /** The label of the combiner, in hexadecimal. */
  label: string;
  /** The sizes of the post-quantum component, in octets. */
  pqPkSize: number;
  pqCtSize: number;
  /** The sizes of the traditional component, in octets. */
  tSeedSize: number;
  tPkSize: number;
  tSkSize: number;
  /** The functions of the hybrid KEM, which take their own options. */
  raw: HybridKemFunctions;
  /** ML-KEM of the hybrid KEM. */
  pq: MlKem;
  /** The other parameter set of ML-KEM, which is not of the hybrid KEM. */
  otherPq: MlKem;
  deriveT: DeriveTraditionalKeyPair<X25519Options>;
  createTEncapsulator: CreateTraditionalEncapsulator<X25519Options>;
  createTDecapsulator: CreateTraditionalDecapsulator<X25519Options>;
  /** Whether the traditional component has an implementation in TypeScript. */
  tFallback: boolean;
  /**
   * The modes which the hybrid KEM works in on every runtime, by what they
   * are in the names of the tests.
   */
  modes: Record<string, Mode>;
  /** The mode which uses nothing of the Web Cryptography API, if any. */
  js?: Mode;
}

const ML_KEM_768: MlKem = {
  derive: deriveMlKem768KeyPair,
  createEncapsulator: createMlKem768Encapsulator,
  createDecapsulator: createMlKem768Decapsulator,
  keyGen: mlKem768KeyGen,
  encap: mlKem768Encap,
  decap: mlKem768Decap,
};
const ML_KEM_1024: MlKem = {
  derive: deriveMlKem1024KeyPair,
  createEncapsulator: createMlKem1024Encapsulator,
  createDecapsulator: createMlKem1024Decapsulator,
  keyGen: mlKem1024KeyGen,
  encap: mlKem1024Encap,
  decap: mlKem1024Decap,
};

/** X25519 in TypeScript only. */
export const JS: X25519Options = { fallback: x25519, forceFallback: true };

/** The hybrid KEM of the Web Cryptography API only. */
export const NATIVE: Mode = { fallback: false };

/** With the fallback, each of whose components has its own. */
export const BOTH: Mode = {};

/** Never the hybrid KEM of the Web Cryptography API: its components. */
export const FORCED: Mode = { force: true };

/** Nothing of the Web Cryptography API, where every component has a fallback. */
const ALL_JS: Mode = { force: true, pq: "forced", t: "forced" };

const ECDH_MODES: Record<string, Mode> = {
  "a fallback": BOTH,
  "forceFallback": FORCED,
  "forceFallback, ML-KEM in TypeScript": { force: true, pq: "forced" },
};

/**
 * The hybrid KEMs of the package. The sizes and the labels are written here
 * again, from draft-irtf-cfrg-concrete-hybrid-kems-04 (Sections 3 and 4),
 * and not taken from the package, which they test.
 */
export const SUITES: Suite[] = [
  {
    name: "MLKEM768-X25519",
    // \.//^\
    label: "5c2e2f2f5e5c",
    pqPkSize: 1184,
    pqCtSize: 1088,
    tSeedSize: 32,
    tPkSize: 32,
    tSkSize: 32,
    raw: {
      generate: generateMlKem768X25519KeyPair,
      derive: deriveMlKem768X25519KeyPair,
      createEncapsulator: createMlKem768X25519Encapsulator,
      createDecapsulator: createMlKem768X25519Decapsulator,
    },
    pq: ML_KEM_768,
    otherPq: ML_KEM_1024,
    deriveT: deriveX25519KeyPair,
    createTEncapsulator: createX25519Encapsulator,
    createTDecapsulator: createX25519Decapsulator,
    tFallback: true,
    modes: {
      ...ECDH_MODES,
      "forceFallback, X25519 in TypeScript": { force: true, t: "forced" },
      "forceFallback, all in TypeScript": ALL_JS,
    },
    js: ALL_JS,
  },
  {
    name: "MLKEM768-P256",
    label: "4d4c4b454d3736382d50323536",
    pqPkSize: 1184,
    pqCtSize: 1088,
    tSeedSize: 128,
    tPkSize: 65,
    tSkSize: 32,
    raw: {
      generate: generateMlKem768P256KeyPair,
      derive: deriveMlKem768P256KeyPair,
      createEncapsulator: createMlKem768P256Encapsulator,
      createDecapsulator: createMlKem768P256Decapsulator,
    },
    pq: ML_KEM_768,
    otherPq: ML_KEM_1024,
    // ECDH takes no options.
    deriveT: deriveP256KeyPair as DeriveTraditionalKeyPair<X25519Options>,
    createTEncapsulator:
      createP256Encapsulator as CreateTraditionalEncapsulator<
        X25519Options
      >,
    createTDecapsulator:
      createP256Decapsulator as CreateTraditionalDecapsulator<
        X25519Options
      >,
    tFallback: false,
    modes: ECDH_MODES,
  },
  {
    name: "MLKEM1024-P384",
    label: "4d4c4b454d313032342d50333834",
    pqPkSize: 1568,
    pqCtSize: 1568,
    tSeedSize: 48,
    tPkSize: 97,
    tSkSize: 48,
    raw: {
      generate: generateMlKem1024P384KeyPair,
      derive: deriveMlKem1024P384KeyPair,
      createEncapsulator: createMlKem1024P384Encapsulator,
      createDecapsulator: createMlKem1024P384Decapsulator,
    },
    pq: ML_KEM_1024,
    otherPq: ML_KEM_768,
    deriveT: deriveP384KeyPair as DeriveTraditionalKeyPair<X25519Options>,
    createTEncapsulator:
      createP384Encapsulator as CreateTraditionalEncapsulator<
        X25519Options
      >,
    createTDecapsulator:
      createP384Decapsulator as CreateTraditionalDecapsulator<
        X25519Options
      >,
    tFallback: false,
    modes: ECDH_MODES,
  },
];

/** The seed of a key pair of ML-KEM, and the one of its encapsulation. */
export const PQ_SEED_SIZE = 64;
export const PQ_ENCAP_SEED_SIZE = 32;

/** The options of a function of ML-KEM in a mode. */
export function pqOptionsOf<F>(
  fallback: F,
  mode: Mode = BOTH,
): { fallback: F; forceFallback?: boolean } | undefined {
  return mode.pq === "native"
    ? undefined
    : mode.pq === "forced"
    ? { fallback, forceFallback: true }
    : { fallback };
}

/** The options of a function of the traditional component in a mode. */
export function tOptionsOf(
  s: Suite,
  mode: Mode = BOTH,
): X25519Options | undefined {
  return !s.tFallback || mode.t === "native"
    ? undefined
    : mode.t === "forced"
    ? JS
    : { fallback: x25519 };
}

/** The options of the functions which generate and derive a key pair. */
export function keyGenOptionsOf(
  s: Suite,
  mode: Mode = BOTH,
): HybridKemKeyGenOptions | undefined {
  if (mode.fallback === false) return undefined;
  const fallback = hybridKemKeyGen(s.pq.derive, s.deriveT, {
    pq: pqOptionsOf(s.pq.keyGen, mode),
    t: tOptionsOf(s, mode),
  });
  return mode.force === undefined
    ? { fallback }
    : { fallback, forceFallback: mode.force };
}

/** The options of the function which creates an encapsulator. */
export function encapsulatorOptionsOf(
  s: Suite,
  mode: Mode = BOTH,
): HybridKemEncapsulatorOptions | undefined {
  if (mode.fallback === false) return undefined;
  const fallback = hybridKemEncap(
    s.pq.createEncapsulator,
    s.createTEncapsulator,
    {
      pq: pqOptionsOf(s.pq.encap, mode),
      t: tOptionsOf(s, mode),
    },
  );
  return mode.force === undefined
    ? { fallback }
    : { fallback, forceFallback: mode.force };
}

/** The options of the function which creates a decapsulator. */
export function decapsulatorOptionsOf(
  s: Suite,
  mode: Mode = BOTH,
): HybridKemDecapsulatorOptions | undefined {
  if (mode.fallback === false) return undefined;
  const fallback = hybridKemDecap(
    s.pq.createDecapsulator,
    s.createTDecapsulator,
    {
      pq: pqOptionsOf(s.pq.decap, mode),
      t: tOptionsOf(s, mode),
    },
  );
  return mode.force === undefined
    ? { fallback }
    : { fallback, forceFallback: mode.force };
}

/** The functions of a hybrid KEM, called in a mode. */
export function functionsOf(s: Suite) {
  return {
    generate: (mode?: Mode) => s.raw.generate(keyGenOptionsOf(s, mode)),
    derive: (seed: Uint8Array, mode?: Mode) =>
      s.raw.derive(seed, keyGenOptionsOf(s, mode)),
    createEncapsulator: (pk: Uint8Array, mode?: Mode) =>
      s.raw.createEncapsulator(pk, encapsulatorOptionsOf(s, mode)),
    createDecapsulator: (sk: Uint8Array, mode?: Mode) =>
      s.raw.createDecapsulator(sk, decapsulatorOptionsOf(s, mode)),
  };
}

/**
 * Decapsulation of a hybrid KEM, from its components and the hashes of the
 * runtime (draft-irtf-cfrg-hybrid-kems, Section 5.5: the framework CG), and
 * not from what the package does with them.
 */
export async function referenceDecap(
  s: Suite,
  sk: Uint8Array,
  ct: Uint8Array,
  mode?: Mode,
): Promise<Uint8Array> {
  const expanded = shake256(sk, PQ_SEED_SIZE + s.tSeedSize);
  const pq = await s.pq.createDecapsulator(
    expanded.subarray(0, PQ_SEED_SIZE),
    pqOptionsOf(s.pq.decap, mode),
  );
  const t = await s.createTDecapsulator(
    expanded.subarray(PQ_SEED_SIZE),
    tOptionsOf(s, mode),
  );
  try {
    const ctT = ct.subarray(s.pqCtSize);
    return sha3_256(
      await pq.decap(ct.subarray(0, s.pqCtSize)),
      await t.decap(ctT),
      ctT,
      t.publicKey,
      hexToBytes(s.label),
    );
  } finally {
    pq.destroy();
    t.destroy();
  }
}

/** Encapsulation of a hybrid KEM, as referenceDecap(). */
export async function referenceEncap(
  s: Suite,
  pk: Uint8Array,
  mode?: Mode,
): Promise<[Uint8Array, Uint8Array]> {
  const pkT = pk.subarray(s.pqPkSize);
  const pq = await s.pq.createEncapsulator(
    pk.subarray(0, s.pqPkSize),
    pqOptionsOf(s.pq.encap, mode),
  );
  const t = await s.createTEncapsulator(pkT, tOptionsOf(s, mode));
  const [ctPq, ssPq] = await pq.encap();
  const [ctT, ssT] = await t.encap();
  const ct = new Uint8Array(ctPq.length + ctT.length);
  ct.set(ctPq);
  ct.set(ctT, ctPq.length);
  return [ct, sha3_256(ssPq, ssT, ctT, pkT, hexToBytes(s.label))];
}
