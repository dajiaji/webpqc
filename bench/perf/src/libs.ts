/**
 * Libraries under comparison, and the adapter entry point source generated
 * for each of them.
 *
 * Every adapter of a kind exposes the same interface, {@link KemAdapter},
 * {@link DsaAdapter} or {@link JoseAdapter}, so that the benchmark loop is
 * identical for all the libraries. What an algorithm needs only once (the WebAssembly module) is
 * created at module load; only the operations themselves are timed.
 */

import type {
  HybridSpec,
  JoseSpec,
  Op,
  Suite,
  TraditionalSuite,
  WebpqcSpec,
} from "./suites.ts";

/**
 * The two variants of `@webpqc/*` which an application chooses between, as in
 * bench/bundle: `@webpqc` has the TypeScript fallbacks, and `@webpqc/native`
 * ("native-only") passes none. `webcrypto` is no library: the Web
 * Cryptography API of the runtime, which the traditional suites are measured
 * with.
 */
export type LibId =
  | "@webpqc"
  | "@webpqc/native"
  | "@noble/post-quantum"
  | "@oqs/liboqs-js"
  | "jose"
  | "webcrypto";

/**
 * A key pair in the form which all the libraries read: the public key and
 * the private key as FIPS 203, 204 and 205 encode them.
 */
export interface Keys {
  pk: Uint8Array;
  sk: Uint8Array;
  /**
   * ML-KEM and ML-DSA, if the library which generated the key pair has it:
   * the seed (64 and 32 octets), which is the private key of `@webpqc/mlkem`
   * and `@webpqc/mldsa`.
   */
  seed?: Uint8Array;
}

export interface Encapsulator {
  encap(): Promise<{ ct: Uint8Array; ss: Uint8Array }>;
}

export interface Decapsulator {
  decap(ct: Uint8Array): Promise<Uint8Array>;
}

export interface KemAdapter {
  /** Generates a key pair, in whatever form the library returns it. */
  keygen(): Promise<unknown>;
  generateKeyPair(): Promise<Keys>;
  /**
   * Whatever the library does with a public key before it encapsulates. A
   * library which takes the key with each call only keeps a reference to it.
   */
  importPublicKey(pk: Uint8Array): Promise<Encapsulator>;
  /** The same for a private key, before it decapsulates. */
  importPrivateKey(keys: Keys): Promise<Decapsulator>;
}

export interface Signer {
  sign(msg: Uint8Array): Promise<Uint8Array>;
}

export interface Verifier {
  verify(sig: Uint8Array, msg: Uint8Array): Promise<boolean>;
}

export interface DsaAdapter {
  /** Generates a key pair, in whatever form the library returns it. */
  keygen(): Promise<unknown>;
  generateKeyPair(): Promise<Keys>;
  /**
   * Whatever the library does with a private key before it signs. A library
   * which takes the key with each message only keeps a reference to it.
   */
  importPrivateKey(keys: Keys): Promise<Signer>;
  /** The same for a public key, before it verifies. */
  importPublicKey(pk: Uint8Array): Promise<Verifier>;
}

/** A JWK: of the key type "AKP", with "alg", "pub" and, if private, "priv". */
export type Jwk = Record<string, unknown>;

/** A key pair as JWKs, which is the form that all the libraries read. */
export interface JwkPair {
  /** The public JWK. */
  pk: Jwk;
  /** The private JWK. */
  sk: Jwk;
}

/** The claims of a JWT. */
export type Claims = Record<string, unknown>;

/** What a JWT has to have, besides a valid signature and "typ": "JWT". */
export interface Expected {
  issuer: string;
  audience: string;
}

export interface JoseSigner {
  /** Signs a JWS of the payload, in the JWS Compact Serialization. */
  signJws(payload: Uint8Array): Promise<string>;
  /** Signs a JWT of the claims, whose "typ" is "JWT". */
  signJwt(claims: Claims): Promise<string>;
}

export interface JoseVerifier {
  /** Verifies the JWS, and returns its payload; rejects otherwise. */
  verifyJws(jws: string): Promise<Uint8Array>;
  /**
   * Verifies the JWT and checks "typ" and its claims, and returns them;
   * rejects otherwise.
   */
  verifyJwt(jwt: string, expected: Expected): Promise<Claims>;
}

export interface JoseAdapter {
  generateKeyPair(): Promise<JwkPair>;
  /** Imports a private JWK to what signs with it. */
  importPrivateKey(jwk: Jwk): Promise<JoseSigner>;
  /** Imports a public JWK to what verifies with it. */
  importPublicKey(jwk: Jwk): Promise<JoseVerifier>;
  /**
   * What computes the JWK Thumbprint (RFC 7638) of the public key, from the
   * form in which the library takes the key: `@webpqc/jose` its octets, which
   * are decoded here, and `jose` (panva/jose) the JWK.
   */
  thumbprinter(jwk: Jwk): Promise<() => Promise<string>>;
}

/** The adapter of a suite of an algorithm. */
export type AlgAdapter = KemAdapter | DsaAdapter;

export type Adapter = (AlgAdapter | JoseAdapter) & {
  /** Native ML-KEM and ML-DSA cannot import expanded private keys. */
  requiresSeed?: boolean;
  /** Why the runtime cannot do the operation of the adapter, if it cannot. */
  unavailable?: (op: Op) => string | undefined;
  /** The number of operations done by the runtime so far, if delegated. */
  nativeCalls?: () => number;
  /** Undoes what loading the adapter changed in the runtime, if anything. */
  dispose?: () => void;
};

export interface Lib {
  readonly id: LibId;
  /** The name in the reports. */
  readonly name: string;
  /** Whether the library implements the algorithm of the suite. */
  supports(suite: Suite): boolean;
  /** Whether the operation is measured for the library; default: all. */
  measures?(op: Op): boolean;
  /** Generates the ESM source of the adapter entry point. */
  entry(suite: Suite): string;
  /** Packages the adapter depends on for the suite. */
  packages(suite: Suite): string[];
}

/**
 * Check native support up front
 * (unavailable: key generation, and each of the two operations by itself,
 * with what the TypeScript implementation gives for the other one), and per
 * iteration (nativeCalls).
 */
function nativeKemCheck(w: WebpqcSpec): string {
  // nativeCalls counts the results which the package takes: it falls back
  // for one of another size. A call returns the promise of the runtime as it
  // is, so that counting does not delay it.
  return `const NAME = "${w.native}";
let calls = 0;
let ctSize = -1;
const subtle = crypto.subtle;
const methods = {
  encapsulateBits: (r) =>
    r?.sharedKey?.byteLength === 32 && r.ciphertext?.byteLength === ctSize,
  decapsulateBits: (r) => r?.byteLength === 32,
  generateKey: (r) => r?.publicKey !== undefined,
};
const originals = {};
for (const [method, accepted] of Object.entries(methods)) {
  const original = subtle[method];
  if (typeof original !== "function") continue;
  originals[method] = original;
  subtle[method] = function (alg, ...args) {
    const res = original.call(this, alg, ...args);
    if (alg?.name === NAME) {
      res.then((r) => {
        if (accepted(r)) calls++;
      }, () => {});
    }
    return res;
  };
}
export const nativeCalls = () => calls;
export function dispose() {
  Object.assign(subtle, originals);
}
const failures = await (async () => {
  const [pk, seed] = await ${w.generateKeyPair}(KEYGEN);
  const [ct, ss] = await (await ${w.createEncapsulator}(pk, PUBLIC)).encap();
  ctSize = ct.byteLength;
  const same = (a, b) =>
    a.length === 32 && b.length === 32 && a.every((v, i) => v === b[i]);
  const check = async (fn) => {
    try {
      return await fn();
    } catch (e) {
      return String(e);
    }
  };
  return {
    keygen: await check(async () => {
      await ${w.generateKeyPair}();
    }),
    encap: await check(async () => {
      const ek = await subtle.importKey(
        "raw-public", pk, { name: NAME }, false, ["encapsulateBits"]);
      const { ciphertext, sharedKey } = await subtle.encapsulateBits(
        { name: NAME }, ek);
      if (ciphertext.byteLength !== ctSize) {
        return "encapsulateBits() returns a ciphertext of another size";
      }
      const recipient = await ${w.createDecapsulator}(seed, PRIVATE);
      const expected = await recipient.decap(new Uint8Array(ciphertext));
      return same(new Uint8Array(sharedKey), expected)
        ? undefined
        : "encapsulateBits() returns another shared secret";
    }),
    decap: await check(async () => {
      const dk = await subtle.importKey(
        "raw-seed", seed, { name: NAME }, false, ["decapsulateBits"]);
      const got = await subtle.decapsulateBits({ name: NAME }, dk, ct);
      return same(new Uint8Array(got), ss)
        ? undefined
        : "decapsulateBits() returns another shared secret";
    }),
  };
})();
const NATIVE = {
  keygen: "keygen",
  encap: "encap",
  "import+encap": "encap",
  decap: "decap",
  "import+decap": "decap",
};
export const unavailable = (op) => failures[NATIVE[op]];
`;
}

/**
 * Check native support up front
 * (unavailable: key generation, and signing with verification), and per
 * iteration (nativeCalls counts a resolved generateKey() and sign(), and a
 * verify() which returns true). `keygen` is false for a JOSE suite, which
 * does not measure it.
 */
function nativeDsaCheck(w: WebpqcSpec, keygen = true): string {
  return `const NAME = "${w.native}";
let calls = 0;
const subtle = crypto.subtle;
const generateKey = subtle.generateKey;
const sign = subtle.sign;
const verify = subtle.verify;
subtle.generateKey = async function (alg, ...args) {
  const pair = await generateKey.call(this, alg, ...args);
  if (alg?.name === NAME) calls++;
  return pair;
};
subtle.sign = async function (alg, ...args) {
  const sig = await sign.call(this, alg, ...args);
  if (alg?.name === NAME) calls++;
  return sig;
};
subtle.verify = async function (alg, ...args) {
  const ok = await verify.call(this, alg, ...args);
  if (alg?.name === NAME && ok === true) calls++;
  return ok;
};
export const nativeCalls = () => calls;
export function dispose() {
  subtle.generateKey = generateKey;
  subtle.sign = sign;
  subtle.verify = verify;
}
const failure = await (async () => {
  // The private key of ML-DSA is the seed, and that of SLH-DSA the whole
  // key: the package imports either as it is.
  const [pk, priv] = await ${w.generateKeyPair}(KEYGEN);
  const msg = new Uint8Array(32);
  try {
    const sk = await crypto.subtle.importKey(
      "${w.nativePrivateFormat}", priv, { name: NAME }, false, ["sign"]);
    const sig = await crypto.subtle.sign({ name: NAME }, sk, msg);
    const vk = await crypto.subtle.importKey(
      "raw-public", pk, { name: NAME }, false, ["verify"]);
    if (!(await crypto.subtle.verify({ name: NAME }, vk, sig, msg))) {
      return "the Web Cryptography API rejects its own signature";
    }
    return undefined;
  } catch (e) {
    return String(e);
  }
})();
const keygenFailure = ${
    keygen
      ? `await (async () => {
  try {
    await ${w.generateKeyPair}();
    return undefined;
  } catch (e) {
    return String(e);
  }
})()`
      : "undefined"
  };
export const unavailable = (op) => op === "keygen" ? keygenFailure : failure;
`;
}

/**
 * `@webpqc/jose` with a signer and a verifier of the package of the
 * algorithm, using native-only or forced TypeScript. A key is a JWK, whose
 * octets the package of the algorithm takes.
 */
function webpqcJoseEntry(
  w: WebpqcSpec,
  jose: JoseSpec,
  native: boolean,
): string {
  const c = jose.constant;
  const lines = [
    `import {
  calculateJwkThumbprint,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  ${c},
  signJws,
  signJwt,
  verifyJws,
  verifyJwt,
} from "@webpqc/jose";
import { ${w.createSigner}, ${w.createVerifier}, ${w.generateKeyPair} } from "${w.pkg}";
${fallbackOptions(w, false)}
export async function generateKeyPair() {
  const [pk, sk] = await ${w.generateKeyPair}(KEYGEN);
  return { pk: exportPublicJwk(${c}, pk), sk: exportPrivateJwk(${c}, pk, sk) };
}
export async function importPrivateKey(jwk) {
  const signer = await ${w.createSigner}(importPrivateJwk(${c}, jwk)${
      native ? "" : ", PRIVATE"
    });
  return {
    signJws: (payload) => signJws(signer, payload),
    signJwt: (claims) => signJwt(signer, claims, { header: { typ: "JWT" } }),
  };
}
export async function importPublicKey(jwk) {
  const verifier = await ${w.createVerifier}(importPublicJwk(${c}, jwk)${
      native ? "" : ", PUBLIC"
    });
  return {
    verifyJws: async (jws) => (await verifyJws(verifier, jws)).payload,
    verifyJwt: async (jwt, { issuer, audience }) =>
      (await verifyJwt(verifier, jwt, { typ: "JWT", issuer, audience })).claims,
  };
}
export async function thumbprinter(jwk) {
  const pk = importPublicJwk(${c}, jwk);
  return () => calculateJwkThumbprint(${c}, pk);
}
`,
  ];
  if (native) lines.push(nativeDsaCheck(w, false));
  return lines.join("");
}

// Reference keys are generated in TypeScript even when the operation
// being measured requires native support. This also lets a native probe
// report an unavailable algorithm before the measurement starts. So the
// adapter of the native-only variant imports the fallbacks as well, for its
// harness alone: what is timed passes none.
function fallbackOptions(w: WebpqcSpec, kem: boolean): string {
  if (w.hybrid !== undefined) return hybridFallbackOptions(w.hybrid);
  const name = w.generateKeyPair.slice("generate".length, -"KeyPair".length);
  const id = name[0].toLowerCase() + name.slice(1);
  const pub = id + (kem ? "Encap" : "Verify");
  const priv = id + (kem ? "Decap" : "Sign");
  return `import {${id}KeyGen,${pub},${priv}} from "${w.pkg}";
const KEYGEN = {fallback:${id}KeyGen,forceFallback:true};
const PUBLIC = {fallback:${pub},forceFallback:true};
const PRIVATE = {fallback:${priv},forceFallback:true};`;
}

/**
 * The same for a hybrid KEM, whose fallbacks are made of the functions of
 * its components: ML-KEM in TypeScript, forced as the fallback itself is,
 * and the traditional component as the package has it by default, which is
 * the X25519 or the ECDH of the Web Cryptography API.
 */
function hybridFallbackOptions(h: HybridSpec): string {
  const id = h.pq[0].toLowerCase() + h.pq.slice(1);
  const of = (make: string, pq: string, t: string, fallback: string) =>
    `{
  fallback: ${make}(${pq}, ${t}, {
    pq: { fallback: ${fallback}, forceFallback: true },
  }),
  forceFallback: true,
}`;
  return `import {
  create${h.t}Decapsulator,
  create${h.t}Encapsulator,
  derive${h.t}KeyPair,
  hybridKemDecap,
  hybridKemEncap,
  hybridKemKeyGen,
} from "@webpqc/hybridkem";
import {
  create${h.pq}Decapsulator,
  create${h.pq}Encapsulator,
  derive${h.pq}KeyPair,
  ${id}Decap,
  ${id}Encap,
  ${id}KeyGen,
} from "${h.pqPkg}";
const KEYGEN = ${
    of(
      "hybridKemKeyGen",
      `derive${h.pq}KeyPair`,
      `derive${h.t}KeyPair`,
      `${id}KeyGen`,
    )
  };
const PUBLIC = ${
    of(
      "hybridKemEncap",
      `create${h.pq}Encapsulator`,
      `create${h.t}Encapsulator`,
      `${id}Encap`,
    )
  };
const PRIVATE = ${
    of(
      "hybridKemDecap",
      `create${h.pq}Decapsulator`,
      `create${h.t}Decapsulator`,
      `${id}Decap`,
    )
  };`;
}

/**
 * Checks the fallback of a hybrid KEM up front (unavailable): it is made of
 * the X25519 or the ECDH of the Web Cryptography API, which the runtime may
 * not have. The suite is then not measured (measure.ts), as the key pair and
 * the ciphertext which every library is measured with come from it.
 *
 * A fallback which runs and derives another shared secret is not one which
 * the runtime cannot do: the adapter then fails to load, and the run with
 * it, as it does where the libraries do not interoperate.
 */
function hybridFallbackCheck(w: WebpqcSpec, label: string): string {
  return `const outcome = await (async () => {
  try {
    const [pk, seed] = await ${w.generateKeyPair}(KEYGEN);
    const [ct, ss] = await (await ${w.createEncapsulator}(pk, PUBLIC)).encap();
    const got = await (await ${w.createDecapsulator}(seed, PRIVATE)).decap(ct);
    return { ss, got };
  } catch (e) {
    return { failure: String(e) };
  }
})();
if (outcome.failure === undefined) {
  const { ss, got } = outcome;
  if (
    ss.length !== 32 || got.length !== 32 || !got.every((v, i) => v === ss[i])
  ) {
    throw new Error(
      ${JSON.stringify(`${label}: the fallback derives another shared secret`)},
    );
  }
}
export const unavailable = () => outcome.failure;
`;
}

function webpqcEntry(suite: Suite, native: boolean): string {
  const w = suite.webpqc;
  if (suite.jose !== undefined) return webpqcJoseEntry(w, suite.jose, native);
  // What holds a key is created by an async function, and its operations
  // are async: an encapsulator and a verifier hold a public key, and a
  // decapsulator and a signer a private key. The private key of ML-KEM and
  // ML-DSA is the seed, which is expanded for the other libraries; the one
  // of HQC and of a hybrid KEM is the seed as well, in the only form it has.
  const kem = suite.kind === "kem";
  const expand = w.expandPrivateKey;
  const forPublicKey = kem ? w.createEncapsulator : w.createVerifier;
  const forPrivateKey = kem ? w.createDecapsulator : w.createSigner;
  const names = [w.generateKeyPair, forPublicKey, forPrivateKey];
  if (expand !== undefined) names.push(expand);
  const lines = [
    `import { ${names.join(", ")} } from "${w.pkg}";
${fallbackOptions(w, kem)}
export const requiresSeed = ${native && expand !== undefined};
export const keygen = () => ${w.generateKeyPair}(${native ? "" : "KEYGEN"});
export async function generateKeyPair() {
${
      expand === undefined
        ? `  const [pk, sk] = await ${w.generateKeyPair}(KEYGEN);
  return { pk, sk };`
        : `  const [pk, seed] = await ${w.generateKeyPair}(KEYGEN);
  return { pk, sk: await ${expand}(seed), seed };`
    }
}
export const importPrivateKey = (keys) =>
  ${forPrivateKey}(keys.seed ?? keys.sk${native ? "" : ", PRIVATE"});
`,
    kem
      ? `export async function importPublicKey(pk) {
  const encapsulator = await ${forPublicKey}(pk${native ? "" : ", PUBLIC"});
  return {
    encap: async () => {
      const [ct, ss] = await encapsulator.encap();
      return { ct, ss };
    },
  };
}
`
      : `export const importPublicKey = (pk) => ${forPublicKey}(pk${
        native ? "" : ", PUBLIC"
      });
`,
  ];
  if (native) lines.push(kem ? nativeKemCheck(w) : nativeDsaCheck(w));
  else if (w.hybrid !== undefined) {
    lines.push(hybridFallbackCheck(w, suite.label));
  }
  return lines.join("");
}

/**
 * With `@webpqc/jose` for a JOSE suite, and with the package of ML-KEM for a
 * hybrid KEM whose fallbacks are made of it: native-only calls none of it.
 */
function webpqcPackages(suite: Suite, native: boolean): string[] {
  const { pkg, hybrid } = suite.webpqc;
  if (suite.jose !== undefined) return ["@webpqc/jose", pkg];
  return hybrid === undefined || native ? [pkg] : [pkg, hybrid.pqPkg];
}

/**
 * `@webpqc/*` with the TypeScript fallbacks, and `forceFallback: true`: the
 * TypeScript implementation on every runtime, which is what this variant
 * does where the runtime does not have the algorithm. A hybrid KEM has ML-KEM
 * in TypeScript, and its traditional component in the Web Cryptography API.
 */
const webpqc: Lib = {
  id: "@webpqc",
  name: "webpqc (TS fallback)",
  supports: () => true,
  packages: (suite) => webpqcPackages(suite, false),
  entry: (suite) => webpqcEntry(suite, false),
};

/**
 * `@webpqc/mlkem`, `@webpqc/hybridkem`, `@webpqc/mldsa` and `@webpqc/slhdsa`
 * without a fallback ("native-only"), which the Web Cryptography API of the
 * runtime does all of, key generation included. For a JOSE suite,
 * `@webpqc/jose` with such a signer and such a verifier; no JWK Thumbprint,
 * which neither of them takes part in.
 */
const webpqcNative: Lib = {
  id: "@webpqc/native",
  name: "webpqc (native-only)",
  supports: (suite) => suite.webpqc.native !== undefined,
  measures: (op) => op !== "thumbprint",
  packages: (suite) => webpqcPackages(suite, true),
  entry: (suite) => webpqcEntry(suite, true),
};

const noble: Lib = {
  id: "@noble/post-quantum",
  name: "noble",
  supports: (suite) => suite.noble !== undefined,
  // The dependencies (@noble/hashes, @noble/curves) come along with it.
  packages: () => ["@noble/post-quantum"],
  entry(suite) {
    if (suite.noble === undefined) {
      throw new Error(`${suite.id}: not implemented by @noble/post-quantum`);
    }
    const [mod, alg] = suite.noble;
    // Synchronous, and a key is given with each call.
    const common = `import { ${alg} } from "${mod}";
export async function keygen() {
  return ${alg}.keygen();
}
export async function generateKeyPair() {
  const { publicKey, secretKey } = ${alg}.keygen();
  return { pk: publicKey, sk: secretKey };
}
`;
    if (suite.kind === "kem") {
      return `${common}export async function importPublicKey(pk) {
  return {
    encap: async () => {
      const { cipherText, sharedSecret } = ${alg}.encapsulate(pk);
      return { ct: cipherText, ss: sharedSecret };
    },
  };
}
export async function importPrivateKey({ sk }) {
  return { decap: async (ct) => ${alg}.decapsulate(ct, sk) };
}
`;
    }
    return `${common}export async function importPrivateKey({ sk }) {
  return { sign: async (msg) => ${alg}.sign(msg, sk) };
}
export async function importPublicKey(pk) {
  return { verify: async (sig, msg) => ${alg}.verify(sig, msg, pk) };
}
`;
  },
};

const liboqs: Lib = {
  id: "@oqs/liboqs-js",
  name: "liboqs (wasm)",
  supports: (suite) => suite.wasm !== undefined,
  packages: () => ["@oqs/liboqs-js"],
  entry(suite) {
    if (suite.wasm === undefined) {
      throw new Error(`${suite.id}: not implemented by @oqs/liboqs-js`);
    }
    const [mod, create] = suite.wasm;
    // The instance has the WebAssembly module. Synchronous, and a key is
    // given with each call.
    const common = `import { ${create} } from "${mod}";
const alg = await ${create}();
export async function keygen() {
  return alg.generateKeyPair();
}
export async function generateKeyPair() {
  const { publicKey, secretKey } = alg.generateKeyPair();
  return { pk: publicKey, sk: secretKey };
}
`;
    if (suite.kind === "kem") {
      return `${common}export async function importPublicKey(pk) {
  return {
    encap: async () => {
      const { ciphertext, sharedSecret } = alg.encapsulate(pk);
      return { ct: ciphertext, ss: sharedSecret };
    },
  };
}
export async function importPrivateKey({ sk }) {
  return { decap: async (ct) => alg.decapsulate(ct, sk) };
}
`;
    }
    return `${common}export async function importPrivateKey({ sk }) {
  return { sign: async (msg) => alg.sign(msg, sk) };
}
export async function importPublicKey(pk) {
  return { verify: async (sig, msg) => alg.verify(msg, sig, pk) };
}
`;
  },
};

/**
 * `jose` (panva/jose), which signs and verifies with the Web Cryptography API
 * of the runtime: the JOSE suites only. A key is imported from a JWK to a
 * `CryptoKey`, as its `importJWK()` does.
 */
const panva: Lib = {
  id: "jose",
  name: "panva/jose",
  supports: (suite) => suite.jose !== undefined,
  packages: () => ["jose"],
  entry(suite) {
    if (suite.jose === undefined) {
      throw new Error(`${suite.id}: not a JOSE suite`);
    }
    // The runtime may not have the algorithm, which the JWK Thumbprint alone
    // does not need.
    return `import {
  calculateJwkThumbprint,
  CompactSign,
  compactVerify,
  exportJWK,
  generateKeyPair as generate,
  importJWK,
  jwtVerify,
  SignJWT,
} from "jose";
const ALG = "${suite.jose.alg}";
export async function generateKeyPair() {
  const { publicKey, privateKey } = await generate(ALG, { extractable: true });
  return { pk: await exportJWK(publicKey), sk: await exportJWK(privateKey) };
}
export async function importPrivateKey(jwk) {
  const key = await importJWK(jwk, ALG);
  return {
    signJws: (payload) =>
      new CompactSign(payload).setProtectedHeader({ alg: ALG }).sign(key),
    signJwt: (claims) =>
      new SignJWT(claims).setProtectedHeader({ alg: ALG, typ: "JWT" }).sign(key),
  };
}
export async function importPublicKey(jwk) {
  const key = await importJWK(jwk, ALG);
  return {
    verifyJws: async (jws) => (await compactVerify(jws, key)).payload,
    verifyJwt: async (jwt, { issuer, audience }) =>
      (await jwtVerify(jwt, key, { typ: "JWT", issuer, audience })).payload,
  };
}
export async function thumbprinter(jwk) {
  return () => calculateJwkThumbprint(jwk);
}
const failure = await (async () => {
  try {
    const { pk, sk } = await generateKeyPair();
    const jws = await (await importPrivateKey(sk)).signJws(new Uint8Array(32));
    await (await importPublicKey(pk)).verifyJws(jws);
    return undefined;
  } catch (e) {
    return String(e);
  }
})();
export const unavailable = (op) => op === "thumbprint" ? undefined : failure;
`;
  },
};

export const LIBS: readonly Lib[] = [
  webpqc,
  webpqcNative,
  noble,
  liboqs,
  panva,
];

/** The libraries which implement the algorithm of the suite. */
export function libsOf(suite: Suite): readonly Lib[] {
  return LIBS.filter((lib) => lib.supports(suite));
}

/**
 * The libraries which implement an algorithm of a suite which has the
 * operation: the ones which a report of the operation has a column for.
 */
export function libsOfOp(op: Op, suites: readonly Suite[]): readonly Lib[] {
  return LIBS.filter((lib) =>
    suites.some((suite) => suite.ops.includes(op) && lib.supports(suite))
  );
}

/**
 * The Web Cryptography API of the runtime, which alone the traditional
 * suites are measured with. It is not one of {@link LIBS}: it implements no
 * algorithm of their suites, and they none of its own.
 */
export const WEB_CRYPTO: { readonly id: LibId; readonly name: string } = {
  id: "webcrypto",
  name: "Web Crypto",
};

/**
 * Generates the ESM source of the adapter of a traditional suite, which
 * calls the Web Cryptography API and nothing else. See
 * {@link TraditionalSuite} for what each operation does. The runtime may not
 * have the algorithm: the adapter then says so for every operation.
 */
export function traditionalEntry(suite: TraditionalSuite): string {
  const kem = suite.kind === "kem";
  const alg = JSON.stringify(suite.algorithm);
  const usages = kem ? '["deriveBits"]' : '["sign", "verify"]';
  const common = `const subtle = crypto.subtle;
const ALG = ${alg};
const octets = async (format, key) =>
  new Uint8Array(await subtle.exportKey(format, key));
export async function generateKeyPair() {
  const pair = await subtle.generateKey(ALG, true, ${usages});
  return {
    pk: await octets("raw", pair.publicKey),
    sk: await octets("pkcs8", pair.privateKey),
  };
}
export const keygen = generateKeyPair;
`;
  if (kem) {
    return `${common}const BITS = 256;
const derive = (publicKey, privateKey) =>
  subtle.deriveBits({ name: ALG.name, public: publicKey }, privateKey, BITS);
export async function importPublicKey(pk) {
  const recipient = await subtle.importKey("raw", pk, ALG, false, []);
  return {
    encap: async () => {
      const ephemeral = await subtle.generateKey(ALG, false, ["deriveBits"]);
      const ss = new Uint8Array(await derive(recipient, ephemeral.privateKey));
      return { ct: await octets("raw", ephemeral.publicKey), ss };
    },
  };
}
export async function importPrivateKey({ sk }) {
  const key = await subtle.importKey("pkcs8", sk, ALG, false, ["deriveBits"]);
  return {
    decap: async (ct) => {
      const ephemeral = await subtle.importKey("raw", ct, ALG, false, []);
      return new Uint8Array(await derive(ephemeral, key));
    },
  };
}
const failure = await (async () => {
  try {
    const keys = await generateKeyPair();
    const { ct, ss } = await (await importPublicKey(keys.pk)).encap();
    const got = await (await importPrivateKey(keys)).decap(ct);
    return ss.length === BITS / 8 && got.length === ss.length &&
        got.every((v, i) => v === ss[i])
      ? undefined
      : "the Web Cryptography API derives another shared secret";
  } catch (e) {
    return String(e);
  }
})();
export const unavailable = () => failure;
`;
  }
  const params = JSON.stringify(
    suite.hash === undefined
      ? { name: suite.algorithm.name }
      : { name: suite.algorithm.name, hash: suite.hash },
  );
  return `${common}const PARAMS = ${params};
export async function importPrivateKey({ sk }) {
  const key = await subtle.importKey("pkcs8", sk, ALG, false, ["sign"]);
  return {
    sign: async (msg) => new Uint8Array(await subtle.sign(PARAMS, key, msg)),
  };
}
export async function importPublicKey(pk) {
  const key = await subtle.importKey("raw", pk, ALG, false, ["verify"]);
  return { verify: (sig, msg) => subtle.verify(PARAMS, key, sig, msg) };
}
const failure = await (async () => {
  try {
    const keys = await generateKeyPair();
    const msg = new Uint8Array(32);
    const sig = await (await importPrivateKey(keys)).sign(msg);
    return await (await importPublicKey(keys.pk)).verify(sig, msg) === true
      ? undefined
      : "the Web Cryptography API rejects its own signature";
  } catch (e) {
    return String(e);
  }
})();
export const unavailable = () => failure;
`;
}
