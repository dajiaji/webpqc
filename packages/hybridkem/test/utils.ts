import { createHash } from "node:crypto";

import {
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem1024KeyPair,
  deriveMlKem768KeyPair,
} from "@webpqc/mlkem";

import {
  type CreateKemDecapsulator,
  type CreateKemEncapsulator,
  createP256Decapsulator,
  createP256Encapsulator,
  createP384Decapsulator,
  createP384Encapsulator,
  type CreateTraditionalDecapsulator,
  type CreateTraditionalEncapsulator,
  createX25519Decapsulator,
  createX25519Encapsulator,
  type DeriveKemKeyPair,
  deriveP256KeyPair,
  deriveP384KeyPair,
  type DeriveTraditionalKeyPair,
  deriveX25519KeyPair,
  x25519,
  type X25519CreateOptions,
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
  derivePq: DeriveKemKeyPair;
  createPqEncapsulator: CreateKemEncapsulator;
  createPqDecapsulator: CreateKemDecapsulator;
  /** The other parameter set of ML-KEM, which is not of the hybrid KEM. */
  deriveOtherPq: DeriveKemKeyPair;
  createOtherPqEncapsulator: CreateKemEncapsulator;
  createOtherPqDecapsulator: CreateKemDecapsulator;
  deriveT: DeriveTraditionalKeyPair<X25519CreateOptions>;
  createTEncapsulator: CreateTraditionalEncapsulator<X25519CreateOptions>;
  createTDecapsulator: CreateTraditionalDecapsulator<X25519CreateOptions>;
  /**
   * The options which the hybrid KEM works with on every runtime, by what
   * they are in the names of the tests. Those of ECDH are the ones which
   * leave the Web Cryptography API on.
   */
  options: Record<string, X25519CreateOptions | undefined>;
  /** The options which use nothing of the Web Cryptography API, if any. */
  js?: X25519CreateOptions;
}

const ML_KEM_768 = {
  derive: deriveMlKem768KeyPair,
  createEncapsulator: createMlKem768Encapsulator,
  createDecapsulator: createMlKem768Decapsulator,
};
const ML_KEM_1024 = {
  derive: deriveMlKem1024KeyPair,
  createEncapsulator: createMlKem1024Encapsulator,
  createDecapsulator: createMlKem1024Decapsulator,
};

/** X25519 in TypeScript only. */
export const JS: X25519CreateOptions = { useWebCrypto: false, x25519 };

const ECDH_OPTIONS: Record<string, X25519CreateOptions | undefined> = {
  "no options": undefined,
  "useWebCrypto: auto": { useWebCrypto: "auto" },
  "useWebCrypto: true": { useWebCrypto: true },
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
    derivePq: ML_KEM_768.derive,
    createPqEncapsulator: ML_KEM_768.createEncapsulator,
    createPqDecapsulator: ML_KEM_768.createDecapsulator,
    deriveOtherPq: ML_KEM_1024.derive,
    createOtherPqEncapsulator: ML_KEM_1024.createEncapsulator,
    createOtherPqDecapsulator: ML_KEM_1024.createDecapsulator,
    deriveT: deriveX25519KeyPair,
    createTEncapsulator: createX25519Encapsulator,
    createTDecapsulator: createX25519Decapsulator,
    options: {
      "no options": undefined,
      "useWebCrypto: auto": { useWebCrypto: "auto" },
      "useWebCrypto: true": { useWebCrypto: true },
      "x25519": { x25519 },
      "useWebCrypto: true, x25519": { useWebCrypto: true, x25519 },
      "useWebCrypto: false, x25519": JS,
    },
    js: JS,
  },
  {
    name: "MLKEM768-P256",
    label: "4d4c4b454d3736382d50323536",
    pqPkSize: 1184,
    pqCtSize: 1088,
    tSeedSize: 128,
    tPkSize: 65,
    tSkSize: 32,
    derivePq: ML_KEM_768.derive,
    createPqEncapsulator: ML_KEM_768.createEncapsulator,
    createPqDecapsulator: ML_KEM_768.createDecapsulator,
    deriveOtherPq: ML_KEM_1024.derive,
    createOtherPqEncapsulator: ML_KEM_1024.createEncapsulator,
    createOtherPqDecapsulator: ML_KEM_1024.createDecapsulator,
    deriveT: deriveP256KeyPair,
    createTEncapsulator: createP256Encapsulator,
    createTDecapsulator: createP256Decapsulator,
    options: ECDH_OPTIONS,
  },
  {
    name: "MLKEM1024-P384",
    label: "4d4c4b454d313032342d50333834",
    pqPkSize: 1568,
    pqCtSize: 1568,
    tSeedSize: 48,
    tPkSize: 97,
    tSkSize: 48,
    derivePq: ML_KEM_1024.derive,
    createPqEncapsulator: ML_KEM_1024.createEncapsulator,
    createPqDecapsulator: ML_KEM_1024.createDecapsulator,
    deriveOtherPq: ML_KEM_768.derive,
    createOtherPqEncapsulator: ML_KEM_768.createEncapsulator,
    createOtherPqDecapsulator: ML_KEM_768.createDecapsulator,
    deriveT: deriveP384KeyPair,
    createTEncapsulator: createP384Encapsulator,
    createTDecapsulator: createP384Decapsulator,
    options: ECDH_OPTIONS,
  },
];

/** The seed of a key pair of ML-KEM, and the one of its encapsulation. */
export const PQ_SEED_SIZE = 64;
export const PQ_ENCAP_SEED_SIZE = 32;

/**
 * Decapsulation of a hybrid KEM, from its components and the hashes of the
 * runtime (draft-irtf-cfrg-hybrid-kems, Section 5.5: the framework CG), and
 * not from what the package does with them.
 */
export async function referenceDecap(
  s: Suite,
  sk: Uint8Array,
  ct: Uint8Array,
  opts?: X25519CreateOptions,
): Promise<Uint8Array> {
  const expanded = shake256(sk, PQ_SEED_SIZE + s.tSeedSize);
  const pq = await s.createPqDecapsulator(
    expanded.subarray(0, PQ_SEED_SIZE),
    opts,
  );
  const t = await s.createTDecapsulator(expanded.subarray(PQ_SEED_SIZE), opts);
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
  opts?: X25519CreateOptions,
): Promise<[Uint8Array, Uint8Array]> {
  const pkT = pk.subarray(s.pqPkSize);
  const pq = await s.createPqEncapsulator(pk.subarray(0, s.pqPkSize), opts);
  const t = await s.createTEncapsulator(pkT, opts);
  const [ctPq, ssPq] = await pq.encap();
  const [ctT, ssT] = await t.encap();
  const ct = new Uint8Array(ctPq.length + ctT.length);
  ct.set(ctPq);
  ct.set(ctT, ctPq.length);
  return [ct, sha3_256(ssPq, ssT, ctT, pkT, hexToBytes(s.label))];
}
