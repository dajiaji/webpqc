/**
 * Algorithms to benchmark: the same set as bench/bundle.
 *
 * Each library side names what its adapter imports.
 *
 * - `webpqc`: the packages of this repository, bundled from their sources.
 *   ML-KEM, ML-DSA and SLH-DSA are measured in the two variants which an
 *   application chooses between: with the TypeScript fallbacks (and
 *   `forceFallback: true`, so that it is TypeScript which is measured), and
 *   native-only, without a fallback.
 * - `noble`: `@noble/post-quantum`, the pure JavaScript implementation which
 *   is most widely used.
 * - `wasm`: `@oqs/liboqs-js`, liboqs compiled to WebAssembly.
 *
 * Neither of the other two implements the version of HQC which `@webpqc/hqc`
 * does (HQC specifications v5.1): `@noble/post-quantum` has no HQC, and
 * liboqs has an earlier version, whose keys and ciphertexts differ. The HQC
 * suites are therefore measured for `@webpqc/hqc` only.
 *
 * `@webpqc/fndsa` implements Falcon of the round 3 submission, as FIPS 206 is
 * not published yet. It is measured against the padded variants of the other
 * two, which have its signature format.
 *
 * The JOSE suites measure `@webpqc/jose`, with the signers and the verifiers
 * of `@webpqc/mldsa`, against `jose` (panva/jose), for the algorithms which
 * that implements: ML-DSA, which it signs and verifies with the Web
 * Cryptography API of the runtime. They have operations of their own.
 *
 * The hybrid KEMs of `@webpqc/hybridkem` are measured against those of
 * `@noble/post-quantum`; liboqs has none. Their variant with the fallbacks
 * has ML-KEM in TypeScript, and the traditional component (X25519 or ECDH)
 * in the Web Cryptography API of the runtime, which is the only one that
 * the package has of ECDH.
 *
 * The traditional suites ({@link TRADITIONAL_SUITES}) are of no library: they
 * measure ECDSA, Ed25519, ECDH and X25519 in the Web Cryptography API of the
 * runtime, which is what an application has before it moves to a post-quantum
 * algorithm, so that the cost of moving can be told from the same run.
 */

/**
 * A key encapsulation mechanism, a digital signature algorithm, or JOSE
 * (JWK, JWS and JWT) with a digital signature algorithm.
 */
export type Kind = "kem" | "dsa" | "jose";

/** The operations of the JOSE suites. */
export const JOSE_OPS = [
  "jws-sign",
  "jws-verify",
  "jwt-sign",
  "jwt-verify",
  "import+jwt-sign",
  "import+jwt-verify",
  "thumbprint",
] as const;
export type JoseOp = (typeof JOSE_OPS)[number];

export const OPS = [
  "keygen",
  "encap",
  "decap",
  "import+encap",
  "import+decap",
  "sign",
  "verify",
  "import+sign",
  "import+verify",
  ...JOSE_OPS,
] as const;
export type Op = (typeof OPS)[number];
/** The operations of the suites of an algorithm. */
export type AlgOp = Exclude<Op, JoseOp>;

const DSA_OPS: readonly Op[] = ["keygen", "sign", "verify"];

/**
 * The operations which the comparison by the length of the message
 * (`--by-message`) measures: the ones which take the message itself, with a
 * key imported beforehand.
 */
export const MESSAGE_OPS: readonly Op[] = ["sign", "verify"];

/**
 * The lengths of the message, in bytes, which it measures by default: from a
 * few bytes to a megabyte.
 */
export const MESSAGE_LENGTHS: readonly number[] = [
  10,
  100,
  1_000,
  10_000,
  100_000,
  1_000_000,
];
/**
 * With the operations which also import the key each time. They matter for
 * ML-KEM, HQC, ML-DSA and FN-DSA, where decoding a key takes a good part of an
 * operation: a decapsulator of HQC derives the key pair from the private
 * key, which is a seed, and a signer of FN-DSA expands the private key to the
 * LDL tree. Importing an SLH-DSA key only copies it.
 */
const KEM_OPS: readonly Op[] = [
  "keygen",
  "encap",
  "decap",
  "import+encap",
  "import+decap",
];
const IMPORT_DSA_OPS: readonly Op[] = [
  ...DSA_OPS,
  "import+sign",
  "import+verify",
];

/** What the adapter of `@webpqc/*` imports from the package. */
export interface WebpqcSpec {
  readonly pkg: string;
  /** The functions of the parameter set. */
  readonly generateKeyPair: string;
  readonly createEncapsulator?: string;
  readonly createDecapsulator?: string;
  readonly createSigner?: string;
  readonly createVerifier?: string;
  /**
   * ML-KEM and ML-DSA: expands the private key, which is a seed, to the form
   * of FIPS 203 and 204, which the other libraries have.
   */
  readonly expandPrivateKey?: string;
  /** The Web Cryptography API name, if the package can delegate to it. */
  readonly native?: string;
  /**
   * The format in which the package imports a private key to the Web
   * Cryptography API, if it delegates signing: the seed of ML-DSA
   * (`raw-seed`), and the whole private key of SLH-DSA (`raw-private`).
   */
  readonly nativePrivateFormat?: "raw-seed" | "raw-private";
  /** A hybrid KEM: the components which its fallbacks are made of. */
  readonly hybrid?: HybridSpec;
}

/**
 * The components of a hybrid KEM of `@webpqc/hybridkem`, which makes a
 * fallback of their functions.
 */
export interface HybridSpec {
  /** The package of the post-quantum component. */
  readonly pqPkg: string;
  /** Its parameter set, as its functions name it: `MlKem768`. */
  readonly pq: string;
  /**
   * The traditional component, as the functions of `@webpqc/hybridkem` name
   * it: `X25519`, `P256` or `P384`.
   */
  readonly t: string;
}

/** `[module, exportName]` */
export type Import = readonly [module: string, name: string];

/** What the adapters of a JOSE suite need, besides the algorithm. */
export interface JoseSpec {
  /**
   * "alg" of the JWKs, the JWSs and the JWTs, which `jose` (panva/jose) takes
   * as well.
   */
  readonly alg: string;
  /** The constant of the algorithm in `@webpqc/jose`. */
  readonly constant: string;
}

export interface Suite {
  readonly id: string;
  readonly label: string;
  readonly kind: Kind;
  readonly ops: readonly Op[];
  readonly webpqc: WebpqcSpec;
  /** Absent if `@noble/post-quantum` does not implement the algorithm. */
  readonly noble?: Import;
  /** Absent if `@oqs/liboqs-js` does not implement the algorithm. */
  readonly wasm?: Import;
  /**
   * A JOSE suite: `webpqc` is then the algorithm which signs and verifies.
   * `jose` (panva/jose) implements the algorithm of every such suite.
   */
  readonly jose?: JoseSpec;
}

const NOBLE_ML_KEM = "@noble/post-quantum/ml-kem.js";
const NOBLE_ML_DSA = "@noble/post-quantum/ml-dsa.js";
const NOBLE_SLH_DSA = "@noble/post-quantum/slh-dsa.js";
const NOBLE_FALCON = "@noble/post-quantum/falcon.js";
const NOBLE_HYBRID = "@noble/post-quantum/hybrid.js";
const LIBOQS_KEM = "@oqs/liboqs-js/kem";
const LIBOQS_SIG = "@oqs/liboqs-js/sig";

const mlKem = (size: number): Suite => ({
  id: `mlkem${size}`,
  label: `ML-KEM-${size}`,
  kind: "kem",
  ops: KEM_OPS,
  webpqc: {
    pkg: "@webpqc/mlkem",
    generateKeyPair: `generateMlKem${size}KeyPair`,
    createEncapsulator: `createMlKem${size}Encapsulator`,
    createDecapsulator: `createMlKem${size}Decapsulator`,
    expandPrivateKey: `expandMlKem${size}PrivateKey`,
    native: `ML-KEM-${size}`,
  },
  noble: [NOBLE_ML_KEM, `ml_kem${size}`],
  wasm: [LIBOQS_KEM, `createMLKEM${size}`],
});

/**
 * A hybrid KEM of draft-irtf-cfrg-concrete-hybrid-kems, of ML-KEM and a
 * traditional key agreement: its private key is a seed, in the only form it
 * has. liboqs has no hybrid KEM.
 */
const hybridKem = (size: number, t: string): Suite => ({
  id: `hybridmlkem${size}${t.toLowerCase()}`,
  label: `MLKEM${size}-${t}`,
  kind: "kem",
  ops: KEM_OPS,
  webpqc: {
    pkg: "@webpqc/hybridkem",
    generateKeyPair: `generateMlKem${size}${t}KeyPair`,
    createEncapsulator: `createMlKem${size}${t}Encapsulator`,
    createDecapsulator: `createMlKem${size}${t}Decapsulator`,
    native: `MLKEM${size}-${t}`,
    hybrid: { pqPkg: "@webpqc/mlkem", pq: `MlKem${size}`, t },
  },
  noble: [NOBLE_HYBRID, `ml_kem${size}_${t.toLowerCase()}`],
});

const mlDsa = (size: number): Suite => ({
  id: `mldsa${size}`,
  label: `ML-DSA-${size}`,
  kind: "dsa",
  ops: IMPORT_DSA_OPS,
  webpqc: {
    pkg: "@webpqc/mldsa",
    generateKeyPair: `generateMlDsa${size}KeyPair`,
    createSigner: `createMlDsa${size}Signer`,
    createVerifier: `createMlDsa${size}Verifier`,
    expandPrivateKey: `expandMlDsa${size}PrivateKey`,
    native: `ML-DSA-${size}`,
    nativePrivateFormat: "raw-seed",
  },
  noble: [NOBLE_ML_DSA, `ml_dsa${size}`],
  wasm: [LIBOQS_SIG, `createMLDSA${size}`],
});

/**
 * JWSs and JWTs of ML-DSA (RFC 9964), and JWKs of its keys. Neither of
 * `@noble/post-quantum` and `@oqs/liboqs-js` implements JOSE.
 */
const joseMlDsa = (size: number): Suite => ({
  id: `josemldsa${size}`,
  label: `ML-DSA-${size}`,
  kind: "jose",
  ops: JOSE_OPS,
  webpqc: mlDsa(size).webpqc,
  jose: { alg: `ML-DSA-${size}`, constant: `ML_DSA_${size}` },
});

const hqc = (level: number): Suite => ({
  id: `hqc${level}`,
  label: `HQC-${level}`,
  kind: "kem",
  ops: KEM_OPS,
  webpqc: {
    pkg: "@webpqc/hqc",
    generateKeyPair: `generateHqc${level}KeyPair`,
    createEncapsulator: `createHqc${level}Encapsulator`,
    createDecapsulator: `createHqc${level}Decapsulator`,
  },
});

const slhDsa = (name: string): Suite => ({
  id: `slhdsashake${name}`,
  label: `SLH-DSA-SHAKE-${name}`,
  kind: "dsa",
  ops: DSA_OPS,
  webpqc: {
    pkg: "@webpqc/slhdsa",
    generateKeyPair: `generateSlhDsaShake${name}KeyPair`,
    createSigner: `createSlhDsaShake${name}Signer`,
    createVerifier: `createSlhDsaShake${name}Verifier`,
    native: `SLH-DSA-SHAKE-${name}`,
    nativePrivateFormat: "raw-private",
  },
  noble: [NOBLE_SLH_DSA, `slh_dsa_shake_${name}`],
  wasm: [LIBOQS_SIG, `createSlhDsaShake${name}`],
});

const fnDsa = (size: number): Suite => ({
  id: `fndsa${size}`,
  label: `FN-DSA-${size}`,
  kind: "dsa",
  ops: IMPORT_DSA_OPS,
  webpqc: {
    pkg: "@webpqc/fndsa",
    generateKeyPair: `generateFnDsa${size}KeyPair`,
    createSigner: `createFnDsa${size}Signer`,
    createVerifier: `createFnDsa${size}Verifier`,
  },
  noble: [NOBLE_FALCON, `falcon${size}padded`],
  wasm: [LIBOQS_SIG, `createFalconPadded${size}`],
});

export const SUITES: readonly Suite[] = [
  mlKem(512),
  mlKem(768),
  mlKem(1024),
  hybridKem(768, "X25519"),
  hybridKem(768, "P256"),
  hybridKem(1024, "P384"),
  mlDsa(44),
  mlDsa(65),
  mlDsa(87),
  hqc(1),
  hqc(3),
  hqc(5),
  slhDsa("128s"),
  slhDsa("128f"),
  slhDsa("192s"),
  slhDsa("192f"),
  slhDsa("256s"),
  slhDsa("256f"),
  fnDsa(512),
  fnDsa(1024),
  joseMlDsa(44),
  joseMlDsa(65),
  joseMlDsa(87),
];

/**
 * The suites of the comparison by the length of the message: the digital
 * signature algorithms which a runtime may have in its Web Cryptography API,
 * so that both variants of `@webpqc/*` can be measured. A key encapsulation
 * mechanism takes no message.
 */
export const MESSAGE_SUITES: readonly Suite[] = SUITES.filter((suite) =>
  suite.kind === "dsa" && suite.webpqc.native !== undefined
);

/**
 * The operations of one of these suites which the comparison measures.
 * Signing with an SLH-DSA parameter set for small signatures is left out: it
 * takes seconds, of which hashing a megabyte is about a hundredth at most, so
 * that the length of the message does not change what the benchmark itself
 * says of it, and measuring it with every length takes most of an hour.
 */
export function messageOps(suite: Suite): readonly Op[] {
  return /^slhdsa.*s$/.test(suite.id) ? ["verify"] : MESSAGE_OPS;
}

/**
 * A traditional algorithm, which the Web Cryptography API of the runtime is
 * measured with: what the post-quantum algorithms are compared with.
 */
export interface TraditionalSuite {
  readonly id: string;
  readonly label: string;
  /**
   * `kem` for a key agreement, which is measured as the key encapsulation
   * mechanism that it makes (see {@link TRADITIONAL_SUITES}).
   */
  readonly kind: "kem" | "dsa";
  readonly ops: readonly Op[];
  /** The algorithm of `generateKey()`, `importKey()` and `deriveBits()`. */
  readonly algorithm: { readonly name: string; readonly namedCurve?: string };
  /** The hash function of `sign()` and `verify()`, if they take one. */
  readonly hash?: string;
}

/** Without the operations which import a key each time. */
const TRADITIONAL_KEM_OPS: readonly Op[] = ["keygen", "encap", "decap"];

/**
 * The traditional algorithms which an application is most likely to move
 * from, with P-256 and with Curve25519: a digital signature algorithm and a
 * key agreement of each.
 *
 * Every operation gives octets where the one of a post-quantum suite does,
 * so that the two are the same work for an application:
 *
 * - `keygen` generates a key pair and exports both keys, as `@webpqc/*`
 *   returns them: the public key as it is sent (`raw`), and the private key
 *   as PKCS #8.
 * - `encap` of a key agreement generates an ephemeral key pair, derives the
 *   shared secret from its private key and the public key of the recipient,
 *   which was imported beforehand, and exports the ephemeral public key,
 *   which is what is sent in place of a ciphertext.
 * - `decap` imports that ephemeral public key, and derives the shared secret
 *   from it and the private key, which was imported beforehand.
 *
 * No key derivation function follows the key agreement: the shared secret is
 * the 32 octets which `deriveBits()` gives.
 */
export const TRADITIONAL_SUITES: readonly TraditionalSuite[] = [
  {
    id: "ecdsap256",
    label: "ECDSA P-256",
    kind: "dsa",
    ops: DSA_OPS,
    algorithm: { name: "ECDSA", namedCurve: "P-256" },
    hash: "SHA-256",
  },
  {
    id: "ed25519",
    label: "Ed25519",
    kind: "dsa",
    ops: DSA_OPS,
    algorithm: { name: "Ed25519" },
  },
  {
    id: "ecdhp256",
    label: "ECDH P-256",
    kind: "kem",
    ops: TRADITIONAL_KEM_OPS,
    algorithm: { name: "ECDH", namedCurve: "P-256" },
  },
  {
    id: "x25519",
    label: "X25519",
    kind: "kem",
    ops: TRADITIONAL_KEM_OPS,
    algorithm: { name: "X25519" },
  },
];

/** Whether the suite of the id is one of {@link TRADITIONAL_SUITES}. */
export function isTraditional(id: string): boolean {
  return TRADITIONAL_SUITES.some((suite) => suite.id === id);
}
