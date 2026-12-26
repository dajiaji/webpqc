/**
 * Probes the support of the runtime for the post-quantum part of "Modern
 * Algorithms in the Web Cryptography API"
 * (https://wicg.github.io/webcrypto-modern-algos/), by calling it: the
 * presence of a method says little.
 *
 * This module has no dependencies and uses only what all the runtimes have,
 * so that its bundle runs on browsers, Node.js, Deno, Bun, Cloudflare Workers
 * and LLRT.
 */

export const PROBE_VERSION = 15;

/**
 * The first version of the probe which watches key generation. An earlier
 * one recorded it as done by webpqc, without a method.
 */
export const KEYGEN_WATCHED_SINCE = 12;

const ML_KEM = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
const ML_DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const SLH_DSA_HASHES = ["SHA2", "SHAKE"];
const SLH_DSA_SETS = ["128s", "128f", "192s", "192f", "256s", "256f"];
const SLH_DSA = SLH_DSA_HASHES.flatMap((hash) =>
  SLH_DSA_SETS.map((set) => `SLH-DSA-${hash}-${set}`)
);

/**
 * The part of the names of the functions of `@webpqc/slhdsa` for a parameter
 * set: "SlhDsaSha2128s" for SLH-DSA-SHA2-128s, "SlhDsaShake128s" for
 * SLH-DSA-SHAKE-128s.
 */
function slhDsaId(hash: string, set: string): string {
  return `SlhDsa${hash === "SHA2" ? "Sha2" : "Shake"}${set}`;
}
const HYBRID_KEM = ["MLKEM768-X25519", "MLKEM768-P256", "MLKEM1024-P384"];

/** The groups of the features, in the order in which a page shows them. */
export const GROUPS: readonly { name: string; features: string[] }[] = [
  { name: "ML-KEM", features: ML_KEM },
  { name: "ML-DSA", features: ML_DSA },
  { name: "SLH-DSA", features: SLH_DSA },
  { name: "Hybrid KEMs", features: HYBRID_KEM },
  {
    name: "Methods",
    features: [
      "encapsulateBits / decapsulateBits",
      "encapsulateKey / decapsulateKey",
      "getPublicKey",
      "SubtleCrypto.supports",
    ],
  },
];

/**
 * The algorithms of webpqc which are not in the Web Cryptography API yet:
 * no specification names them, so the probe does not ask a runtime for
 * them. webpqc is run with them all the same.
 */
export const UNSPECIFIED: readonly { name: string; features: string[] }[] = [
  { name: "FN-DSA", features: ["FN-DSA-512", "FN-DSA-1024"] },
  { name: "HQC", features: ["HQC-1", "HQC-3", "HQC-5"] },
];

/**
 * The outcome of a check: passed, failed, failed with an error message, or
 * not run (`null`), as it needs what a check which failed gives.
 */
export type Check = boolean | string | null;

/**
 * "yes" if all the checks passed, "no" if none did, and "partial" otherwise.
 */
export type Status = "yes" | "partial" | "no";

/** A feature of the Web Cryptography API on a runtime. */
export interface Feature {
  native: Status;
  /**
   * The checks, which are the same ones in the same order on every runtime:
   * one for each method which the feature is called with.
   */
  checks: Record<string, Check>;
  /** What `SubtleCrypto.supports()` says, if it can be asked. */
  supports?: boolean;
}

/** How a package of webpqc did an operation on a runtime. */
export interface WebpqcOperation {
  /**
   * The method of `crypto.subtle` which the package can delegate it to. An
   * operation without one is always done by the package: the ones of an
   * algorithm which is not in the Web Cryptography API.
   */
  method?: string;
  /**
   * "native" if the method did it, "typescript" if the package did,
   * "components" if the package did it with its components, some of which
   * the Web Cryptography API did (see `components`), "unknown" if it is not
   * known which of them did, as the method cannot be watched, "failed", and
   * "not-run" after an operation which failed.
   */
  by:
    | "native"
    | "typescript"
    | "components"
    | "unknown"
    | "failed"
    | "not-run";
  /**
   * The error of an operation which failed. For one which the package did
   * although it called the method: the error of the method, or that the
   * package did not take its result.
   */
  note?: string;
  /**
   * Of a hybrid KEM which the method did not do: whether the Web
   * Cryptography API did each of its components, which are named as in the
   * API ("ML-KEM-768", "X25519" and "ECDH P-256"). The package did the rest:
   * the components which it did not, and the combiner.
   */
  components?: Record<string, boolean>;
}

/** How a package of webpqc behaves for an algorithm on a runtime. */
export interface WebpqcResult {
  /** `null` if the package was not run. */
  works: boolean | null;
  /**
   * Set if the package was not run: SLH-DSA with a parameter set for small
   * signatures, whose signing in TypeScript takes long, where the probe was
   * told not to (see ProbeOptions.slow). Neither whether it works nor what it
   * delegates to is then known.
   */
  notRun?: boolean;
  /**
   * Whether it delegated to the Web Cryptography API with its default
   * options: `true` if all the operations which it can delegate, the key
   * generation included, were done by it, `"partial"` if only some of them
   * were, or some components of them (see WebpqcOperation.components),
   * `false` if none was, and `null` if it is unknown.
   */
  native: boolean | "partial" | null;
  /**
   * The operations, which are the same ones in the same order on every
   * runtime: the key generation, the encapsulation and the decapsulation of
   * a KEM, and the key generation, the signing and the verification, without
   * and with a context, of a signature algorithm.
   */
  operations?: Record<string, WebpqcOperation>;
  /**
   * Of a probe before the operations: whether each method of the Web
   * Cryptography API gave a result which the package took.
   */
  delegated?: Record<string, boolean>;
  /** The error of the first operation which failed. */
  error?: string;
}

export interface Runtime {
  name: string;
  version: string;
  userAgent?: string;
  /** The flags which the runtime ran with, if they are not its defaults. */
  flags?: string[];
}

/** The sources of `@webpqc/*` which a bundle of the probe was built from. */
export interface Source {
  /**
   * The revision of the repository, with `-dirty` if the packages or the
   * probe had changes which were not committed.
   */
  revision: string;
  /**
   * The version of each package which the probe runs, by its name without
   * the scope, e.g. `mlkem`. The sources may be later than the release.
   */
  packages: Record<string, string>;
}

/** {@link Source} of this bundle, which the build defines. */
declare const __WEBPQC_SOURCE__: Source | undefined;

export interface ProbeResult {
  probeVersion: number;
  probedAt: string;
  /** Absent in the results of an earlier build, which did not record it. */
  source?: Source;
  runtime: Runtime;
  features: Record<string, Feature>;
  webpqc: Record<string, WebpqcResult>;
}

/**
 * A package of webpqc. Functions and fallback objects are looked up by name.
 */
// deno-lint-ignore no-explicit-any
export type Lib = Record<string, any>;

/** Select the fallback of this operation, forcing it for reference data. */
function options(
  lib: Lib,
  prefix: string,
  operation: string,
  forceFallback = false,
) {
  const id = prefix[0].toLowerCase() + prefix.slice(1);
  const fallback = lib[id + operation];
  if (!fallback) throw new Error(`Missing ${id}${operation}`);
  return { fallback, forceFallback };
}

export interface Libs {
  mlkem?: Lib;
  mldsa?: Lib;
  slhdsa?: Lib;
  fndsa?: Lib;
  hqc?: Lib;
  /** Run with the ML-KEM of `mlkem`, which it needs. */
  hybridkem?: Lib;
}

/**
 * `crypto.subtle` with the modern algorithms, which the type definitions of
 * TypeScript do not have yet: its methods are called with their names, key
 * formats and usages.
 */
// deno-lint-ignore no-explicit-any
type Subtle = any;

type Step = [name: string, fn: () => unknown, required?: boolean];

const KEM_USAGES: [string, string] = ["encapsulateBits", "decapsulateBits"];
const MSG = new TextEncoder().encode("hello world");
const CONTEXT = new TextEncoder().encode("context");
const TIMEOUT_MS = 60000;
/**
 * For webpqc with a parameter set of SLH-DSA for small signatures: signing
 * with one takes seconds in TypeScript, and minutes on a runtime without a
 * JIT compiler.
 */
const SLOW_TIMEOUT_MS = 1_800_000;

function equal(a: ArrayBuffer | Uint8Array, b: ArrayBuffer | Uint8Array) {
  const x = new Uint8Array(a);
  const y = new Uint8Array(b);
  if (x.length !== y.length) return false;
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

function message(e: unknown): string {
  const error = e as { name?: string; message?: string } | undefined;
  const name = error?.name ? `${error.name}: ` : "";
  return (name + (error?.message !== undefined ? error.message : String(e)))
    .slice(0, 200);
}

/** Thrown by a step which is not run: see need(). */
const NOT_RUN = Symbol("not run");

/**
 * What a step needs of one before it. The step is not run if that one failed
 * and so gave nothing.
 */
function need<T>(value: T | undefined): T {
  if (value === undefined) throw NOT_RUN;
  return value;
}

/** Fails a step with the reason, which the page shows. */
function expect(condition: boolean, reason: string): void {
  if (!condition) throw new Error(reason);
}

/**
 * Runs the steps in order. A step which returns `false` or throws fails. All
 * the steps are in the result, so that it has the same ones on every runtime:
 * one which lacks what it needs is not run (see need()), and neither are the
 * steps after one which failed, if `required` is set for it.
 */
async function run(steps: Step[]): Promise<Record<string, Check>> {
  const checks: Record<string, Check> = {};
  let stopped = false;
  for (const [name, fn, required] of steps) {
    if (stopped) {
      checks[name] = null;
      continue;
    }
    try {
      // A step may throw before it returns a promise.
      const outcome = await withTimeout(
        Promise.resolve().then(fn),
        TIMEOUT_MS,
      );
      checks[name] = outcome !== false;
    } catch (e: unknown) {
      checks[name] = e === NOT_RUN ? null : message(e);
    }
    if (required && checks[name] !== true) stopped = true;
  }
  return checks;
}

function summarize(checks: Record<string, Check>): Status {
  const values = Object.values(checks);
  if (!values.some((v) => v === true)) return "no";
  return values.every((v) => v === true) ? "yes" : "partial";
}

/** What `SubtleCrypto.supports()` says, or undefined if it cannot be asked. */
function supportsSays(
  subtle: Subtle,
  operation: string,
  name: string,
): boolean | undefined {
  try {
    const supports = subtle.constructor.supports;
    if (typeof supports !== "function") return undefined;
    return supports.call(subtle.constructor, operation, name) === true;
  } catch {
    return undefined;
  }
}

/** [publicKey, privateKey], in the raw formats of the API. */
type RawKeyPair = [Uint8Array, Uint8Array];

/** The key pair which a key belongs to: the generated one, or one of webpqc. */
type Pair = "generated" | "webpqc";

/** A key which the runtime gave: a generated one, or an imported one. */
interface Held {
  key: CryptoKey;
  pair: Pair;
  /** Tells an imported key in the reason of a failure. */
  label: string;
}

const IMPORTED = "With the imported key: ";

/**
 * Added to the reason of a failure with what a key gave, a ciphertext or a
 * signature, to tell the key if it is not a generated one.
 */
const OF_IMPORTED = " It is one of the imported key.";
const OF_WEBPQC = " It is one of webpqc.";
const noteOf = (label: string) => label === "" ? "" : OF_IMPORTED;

/**
 * The public key of a private key in its raw format, for an algorithm where
 * it can be told.
 */
type PublicOf = (sk: Uint8Array) => Promise<Uint8Array>;

/**
 * The keys which an algorithm is checked with: the generated key pair, what
 * was exported of it, and the imported keys. The index of a key is 0 for a
 * public one, and 1 for a private one.
 */
interface Keys {
  generated?: CryptoKeyPair;
  /** The generated key pair in the raw formats, as the runtime exported it. */
  exported: [Uint8Array?, Uint8Array?];
  imported: [Held?, Held?];
  /**
   * The key to import, and its key pair: the exported one, so that an
   * exported key is seen to be one which the runtime takes back. If it was
   * not exported, the one of webpqc, so that a runtime which generates or
   * exports no key is still seen to import one. Not run without either.
   */
  toImport(i: 0 | 1): Promise<[Uint8Array, Pair]>;
  /** The keys which the runtime gave: the generated one and the imported one. */
  held(i: 0 | 1): Held[];
  /** A key of a key pair in its raw format, if it is known. */
  raw(pair: Pair, i: 0 | 1): Promise<Uint8Array | undefined>;
}

function keysOf(keyPair: (() => Promise<RawKeyPair>) | undefined): Keys {
  let own: Promise<RawKeyPair> | undefined;
  const keys: Keys = {
    exported: [],
    imported: [],
    toImport: async (i) => {
      const raw = keys.exported[i];
      if (raw !== undefined) return [raw, "generated"];
      return [(await (own ??= need(keyPair)()))[i], "webpqc"];
    },
    held: (i) => {
      const held: Held[] = [];
      const pair = keys.generated;
      if (pair !== undefined) {
        const key = i === 0 ? pair.publicKey : pair.privateKey;
        held.push({ key, pair: "generated", label: "" });
      }
      const imported = keys.imported[i];
      if (imported !== undefined) held.push(imported);
      return held;
    },
    raw: async (pair, i) =>
      pair === "generated" ? keys.exported[i] : (await own)?.[i],
  };
  return keys;
}

/** What a check needs at least one of: it is not run without any. */
function atLeastOne<T>(list: T[]): T[] {
  return need(list.length > 0 ? list : undefined);
}

/**
 * Does `fn` with each of the keys, also after it failed with one of them, so
 * that the checks which follow have what the other keys gave. It then fails
 * as it first did, telling the key if it is an imported one.
 */
async function each(
  keys: Held[],
  fn: (held: Held) => Promise<void>,
): Promise<void> {
  let failed = false;
  let failure: unknown;
  for (const held of keys) {
    try {
      await fn(held);
    } catch (e: unknown) {
      if (failed) continue;
      failed = true;
      const error = e as { name?: string; message?: string } | undefined;
      // The reason alone of a failed expect(), and the name of another error.
      const reason = error?.name === "Error" && error.message !== undefined
        ? error.message
        : message(e);
      failure = held.label === "" ? e : new Error(held.label + reason);
    }
  }
  if (failed) throw failure;
}

/**
 * The checks of the keys of an algorithm, which are the same ones for every
 * algorithm, but for the raw format of the private key: one for each method
 * which a key is generated, exported and imported with, and for each raw
 * format.
 *
 * A check does not depend on the ones before it where it need not, so that a
 * runtime which has only a part of the algorithm is seen to have it: see
 * `Keys.toImport`. That a key which was exported or imported is the right one,
 * and one which works, is seen by the checks of the operations, which are done
 * with the imported keys as well as with the generated ones. An exported
 * private key is also checked here, against the exported public key, where
 * `publicOf` tells the public key of a private one.
 *
 * `usages` are the ones of a public key and of a private key.
 */
function keySteps(
  subtle: Subtle,
  name: string,
  usages: [string, string],
  privateFormat: "raw-seed" | "raw-private",
  privateSize: number,
  keys: Keys,
  publicOf: PublicOf | undefined,
): Step[] {
  const formats = ["raw-public", privateFormat];
  const exportKey = async (i: 0 | 1) => {
    const { publicKey, privateKey } = need(keys.generated);
    return new Uint8Array(
      await subtle.exportKey(formats[i], i === 0 ? publicKey : privateKey),
    );
  };
  const importKey = async (i: 0 | 1) => {
    const [raw, pair] = await keys.toImport(i);
    const key = await subtle.importKey(
      formats[i],
      raw,
      { name },
      false,
      [usages[i]],
    );
    keys.imported[i] = { key, pair, label: IMPORTED };
  };
  return [
    ["generateKey", async () => {
      const pair = await subtle.generateKey({ name }, true, [...usages]);
      expect(
        pair?.publicKey !== undefined && pair?.privateKey !== undefined,
        "It gave no key pair.",
      );
      keys.generated = pair;
    }],
    ["exportKey (raw-public)", async () => {
      const pk = await exportKey(0);
      expect(pk.length > 0, "The public key is empty.");
      keys.exported[0] = pk;
    }],
    [`exportKey (${privateFormat})`, async () => {
      const sk = await exportKey(1);
      expect(
        sk.length === privateSize,
        `The private key is not ${privateSize} octets.`,
      );
      const pk = keys.exported[0];
      let expected: Uint8Array | undefined;
      if (pk !== undefined && publicOf !== undefined) {
        try {
          expected = await publicOf(sk);
        } catch {
          // webpqc cannot tell it here, e.g. a hybrid KEM with ECDH on a
          // runtime without it: not compared.
        }
      }
      expect(
        expected === undefined || equal(pk!, expected),
        "The exported keys are not a key pair.",
      );
      keys.exported[1] = sk;
    }],
    ["importKey (raw-public)", () => importKey(0)],
    [`importKey (${privateFormat})`, () => importKey(1)],
  ];
}

/**
 * The TypeScript implementation of webpqc of a KEM, which a runtime is
 * checked against.
 */
interface KemOfWebpqc {
  keyPair(): Promise<RawKeyPair>;
  /** [ciphertext, sharedSecret] */
  encap(pk: Uint8Array): Promise<[Uint8Array, Uint8Array]>;
  decap(sk: Uint8Array, ct: Uint8Array): Promise<Uint8Array>;
}

/** What was encapsulated to a public key, with the key pair of the key. */
interface Encapsulated {
  pair: Pair;
  ct: Uint8Array;
  ss: Uint8Array;
  /** Whose it is, if not of a generated key: for the reason of a failure. */
  note: string;
}

/**
 * The checks of a KEM, which are the same ones for every KEM: the ones of
 * its keys (see keySteps()), and one for each method which it is called
 * with.
 *
 * The operations are done with every key which the runtime gave, the
 * generated ones and the imported ones, so that a key which does not work
 * fails them. What is encapsulated to a public key is decapsulated with each
 * private key of its key pair: an exported key which was imported is so seen
 * to be the one of the generated key pair.
 */
function probeKem(
  subtle: Subtle,
  name: string,
  seedSize: number,
  webpqc: KemOfWebpqc | undefined,
  publicOf: PublicOf | undefined,
): Promise<Record<string, Check>> {
  const keys = keysOf(webpqc && (() => webpqc.keyPair()));
  // What the runtime encapsulated.
  const encapsulated: Encapsulated[] = [];
  // What the runtime gave for a modified ciphertext, for each key pair.
  const modified = new Map<Pair, { ct: Uint8Array; ss: Uint8Array }>();
  const steps: Step[] = [
    ...keySteps(subtle, name, KEM_USAGES, "raw-seed", seedSize, keys, publicOf),
    [
      "encapsulateBits",
      () =>
        each(atLeastOne(keys.held(0)), async ({ key, pair, label }) => {
          const result = await subtle.encapsulateBits({ name }, key);
          const ss = new Uint8Array(result.sharedKey);
          expect(ss.length === 32, "The shared secret is not 32 octets.");
          const ct = new Uint8Array(result.ciphertext);
          encapsulated.push({ pair, ct, ss, note: noteOf(label) });
        }),
    ],
    ["decapsulateBits", async () => {
      let checked = false;
      // What the private keys of a key pair decapsulate: what the runtime
      // encapsulated to its public keys or, if it did not, what webpqc does,
      // if it has the public key. It is the same for each of them, as what
      // they give for a modified ciphertext is compared.
      const made = new Map<Pair, Promise<Encapsulated[]>>();
      const encapsulatedTo = (pair: Pair): Promise<Encapsulated[]> => {
        let from = made.get(pair);
        if (from === undefined) {
          from = (async () => {
            const ofRuntime = encapsulated.filter((e) => e.pair === pair);
            if (ofRuntime.length > 0) return ofRuntime;
            const pk = await keys.raw(pair, 0);
            if (webpqc === undefined || pk === undefined) return [];
            const [ct, ss] = await webpqc.encap(pk);
            return [{ pair, ct, ss, note: OF_WEBPQC }];
          })();
          made.set(pair, from);
        }
        return from;
      };
      await each(atLeastOne(keys.held(1)), async ({ key, pair }) => {
        const from = await encapsulatedTo(pair);
        if (from.length === 0) return;
        checked = true;
        for (const { ct, ss, note } of from) {
          expect(
            equal(ss, await subtle.decapsulateBits({ name }, key, ct)),
            "The shared secrets mismatch." + note,
          );
        }
        // A ciphertext of the right length which is not one of the public
        // key is not rejected: ML-KEM gives a shared secret for it as well,
        // another one, which it derives from the ciphertext and from the half
        // of the seed which nothing else tells (implicit rejection). So the
        // private keys of a key pair give the same one for it, and a seed
        // which was exported with another half is seen here. The first octet
        // of a ciphertext is one of ML-KEM in the hybrid KEMs as well.
        const ct = from[0].ct.slice();
        ct[0] ^= 1;
        let ss: Uint8Array;
        try {
          ss = new Uint8Array(await subtle.decapsulateBits({ name }, key, ct));
        } catch (e: unknown) {
          throw new Error("A modified ciphertext was rejected: " + message(e));
        }
        expect(
          ss.length === 32,
          "The shared secret for a modified ciphertext is not 32 octets.",
        );
        expect(
          !equal(ss, from[0].ss),
          "A modified ciphertext gave the shared secret of the ciphertext.",
        );
        const other = modified.get(pair);
        if (other === undefined) {
          modified.set(pair, { ct, ss });
        } else {
          expect(
            equal(other.ss, ss),
            "The private keys of the key pair give different shared secrets " +
              "for a modified ciphertext.",
          );
        }
      });
      // Not run if there was nothing to decapsulate.
      need(checked || undefined);
    }],
  ];
  if (webpqc !== undefined) {
    // The TypeScript implementation of webpqc and the native one give the
    // same shared secrets in both directions, with each key of the runtime
    // whose key pair webpqc has: the exported one, or its own.
    steps.push(["interoperates with webpqc", async () => {
      let checked = false;
      for (const { pair, ct, ss, note } of encapsulated) {
        const sk = await keys.raw(pair, 1);
        if (sk === undefined) continue;
        checked = true;
        expect(
          equal(ss, await webpqc.decap(sk, ct)),
          "webpqc decapsulated another shared secret." + note,
        );
      }
      await each(keys.held(1), async ({ key, pair }) => {
        const pk = await keys.raw(pair, 0);
        if (pk === undefined) return;
        checked = true;
        const [ct, ss] = await webpqc.encap(pk);
        expect(
          equal(ss, await subtle.decapsulateBits({ name }, key, ct)),
          "The runtime decapsulated another shared secret.",
        );
      });
      // So is the shared secret for a modified ciphertext, which tells that
      // the half of the seed which it is derived from is the one of the
      // runtime.
      for (const [pair, { ct, ss }] of modified) {
        const sk = await keys.raw(pair, 1);
        if (sk === undefined) continue;
        checked = true;
        expect(
          equal(ss, await webpqc.decap(sk, ct)),
          "webpqc decapsulated another shared secret for a modified " +
            "ciphertext.",
        );
      }
      need(checked || undefined);
    }]);
  }
  return run(steps);
}

function probeMlKem(
  subtle: Subtle,
  name: string,
  lib: Lib | undefined,
): Promise<Record<string, Check>> {
  if (lib === undefined) {
    return probeKem(subtle, name, 64, undefined, undefined);
  }
  const n = name.slice("ML-KEM-".length);
  const prefix = `MlKem${n}`;
  const derive = (seed: Uint8Array): Promise<RawKeyPair> =>
    lib[`derive${prefix}KeyPair`](seed, options(lib, prefix, "KeyGen", true));
  return probeKem(
    subtle,
    name,
    64,
    {
      keyPair: () => derive(crypto.getRandomValues(new Uint8Array(64))),
      encap: async (pk) =>
        await (await lib[`create${prefix}Encapsulator`](
          pk,
          options(lib, prefix, "Encap", true),
        )).encap(),
      decap: async (sk, ct) =>
        await (await lib[`create${prefix}Decapsulator`](
          sk,
          options(lib, prefix, "Decap", true),
        )).decap(ct),
    },
    async (seed) => (await derive(seed))[0],
  );
}

/**
 * The components of a hybrid KEM: the parameter set of ML-KEM and the
 * traditional one, as the functions of `@webpqc/mlkem` and
 * `@webpqc/hybridkem` name them.
 */
const HYBRID_COMPONENTS: Record<string, [pq: string, t: string]> = {
  "MLKEM768-X25519": ["768", "X25519"],
  "MLKEM768-P256": ["768", "P256"],
  "MLKEM1024-P384": ["1024", "P384"],
};

/**
 * Force the hybrid and component fallbacks for reference data. P-256
 * and P-384 always use Web Crypto ECDH. For application probes every
 * layer may independently choose a native implementation.
 */
function hybridKemOf(
  mlkem: Lib,
  hybridkem: Lib,
  name: string,
  reference: boolean,
  onX25519?: () => void,
) {
  const [n, t] = HYBRID_COMPONENTS[name];
  const pq = `MlKem${n}`;
  const prefix = pq + t;
  const traditional = t !== "X25519" ? undefined : {
    fallback: (k: Uint8Array, u: Uint8Array) => {
      onX25519?.();
      return hybridkem.x25519(k, u);
    },
    forceFallback: reference,
  };
  function route(op: string, fn: string, role: string) {
    return {
      forceFallback: reference,
      fallback: hybridkem[`hybridKem${op}`](
        mlkem[fn + pq + role],
        hybridkem[fn + t + role],
        { pq: options(mlkem, pq, op, reference), t: traditional },
      ),
    };
  }
  const keys = route("KeyGen", "derive", "KeyPair");
  const encap = route("Encap", "create", "Encapsulator");
  const decap = route("Decap", "create", "Decapsulator");
  return {
    derive: (seed: Uint8Array): Promise<RawKeyPair> =>
      hybridkem[`derive${prefix}KeyPair`](seed, keys),
    generate: (): Promise<RawKeyPair> =>
      hybridkem[`generate${prefix}KeyPair`](keys),
    encapsulator: (pk: Uint8Array) =>
      hybridkem[`create${prefix}Encapsulator`](pk, encap),
    decapsulator: (sk: Uint8Array) =>
      hybridkem[`create${prefix}Decapsulator`](sk, decap),
  };
}

function probeHybridKem(
  subtle: Subtle,
  name: string,
  libs: Libs,
): Promise<Record<string, Check>> {
  const { mlkem, hybridkem } = libs;
  if (mlkem === undefined || hybridkem === undefined) {
    return probeKem(subtle, name, 32, undefined, undefined);
  }
  const kem = hybridKemOf(mlkem, hybridkem, name, true);
  return probeKem(
    subtle,
    name,
    32,
    {
      keyPair: () => kem.derive(crypto.getRandomValues(new Uint8Array(32))),
      encap: async (pk) => await (await kem.encapsulator(pk)).encap(),
      decap: async (sk, ct) => await (await kem.decapsulator(sk)).decap(ct),
    },
    async (seed) => (await kem.derive(seed))[0],
  );
}

/**
 * The TypeScript implementation of webpqc of a signature algorithm, which a
 * runtime is checked against.
 */
interface SignatureOfWebpqc {
  keyPair(): Promise<RawKeyPair>;
  /** Not given if signing takes long. */
  sign?(sk: Uint8Array, context?: Uint8Array): Promise<Uint8Array>;
  verify(pk: Uint8Array, sig: Uint8Array): Promise<boolean>;
}

/**
 * The checks of a signature algorithm, which are the same ones for every
 * signature algorithm, but for the raw format of the private key: the ones
 * of its keys (see keySteps()), and one for each method which it is called
 * with, without and with a context.
 *
 * As for a KEM (see probeKem()), the operations are done with every key
 * which the runtime gave: what is signed with a private key is verified with
 * each public key of its key pair.
 */
function probeSignature(
  subtle: Subtle,
  name: string,
  privateFormat: "raw-seed" | "raw-private",
  privateSize: number,
  webpqc: SignatureOfWebpqc | undefined,
  publicOf: PublicOf | undefined,
): Promise<Record<string, Check>> {
  const keys = keysOf(webpqc && (() => webpqc.keyPair()));
  const context = CONTEXT;
  const algorithms = [{ name }, { name, context }];
  // What the runtime signed, without and with the context, with the key pair
  // of the private key.
  const signed: { pair: Pair; sig: Uint8Array; note: string }[][] = [[], []];
  const sign = (i: 0 | 1) => () =>
    each(atLeastOne(keys.held(1)), async ({ key, pair, label }) => {
      const sig = new Uint8Array(await subtle.sign(algorithms[i], key, MSG));
      expect(sig.length > 0, "The signature is empty.");
      signed[i].push({ pair, sig, note: noteOf(label) });
    });
  const verify = (i: 0 | 1) => async () => {
    let checked = false;
    await each(atLeastOne(keys.held(0)), async ({ key, pair }) => {
      let from = signed[i].filter((s) => s.pair === pair);
      if (from.length === 0) {
        // The runtime did not sign with the private key of the public one:
        // webpqc does, if it has it.
        const sk = await keys.raw(pair, 1);
        if (webpqc?.sign === undefined || sk === undefined) return;
        const sig = await webpqc.sign(sk, i === 0 ? undefined : context);
        from = [{ pair, sig, note: OF_WEBPQC }];
      }
      checked = true;
      for (const { sig, note } of from) {
        expect(
          await subtle.verify(algorithms[i], key, sig, MSG) === true,
          "A valid signature was rejected." + note,
        );
      }
      const sig = from[0].sig;
      if (i === 0) {
        const other = new Uint8Array(MSG.length);
        expect(
          await subtle.verify(algorithms[i], key, sig, other) === false,
          "The signature of another message was accepted.",
        );
      } else {
        // The runtime did not ignore the context.
        expect(
          await subtle.verify({ name }, key, sig, MSG) === false,
          "The signature was accepted without its context.",
        );
      }
    });
    // Not run if there was nothing to verify.
    need(checked || undefined);
  };
  const steps: Step[] = [
    ...keySteps(
      subtle,
      name,
      ["verify", "sign"],
      privateFormat,
      privateSize,
      keys,
      publicOf,
    ),
    ["sign", sign(0)],
    ["verify", verify(0)],
    ["sign (context)", sign(1)],
    ["verify (context)", verify(1)],
  ];
  if (webpqc !== undefined) {
    // The TypeScript implementation of webpqc and the native one accept the
    // signatures of each other, with each key of the runtime whose key pair
    // webpqc has: the exported one, or its own.
    steps.push(["interoperates with webpqc", async () => {
      let checked = false;
      for (const { pair, sig, note } of signed[0]) {
        const pk = await keys.raw(pair, 0);
        if (pk === undefined) continue;
        checked = true;
        expect(
          await webpqc.verify(pk, sig),
          "webpqc rejected the signature of the runtime." + note,
        );
      }
      // The other direction, where signing by webpqc does not take long.
      const signByWebpqc = webpqc.sign;
      if (signByWebpqc !== undefined) {
        await each(keys.held(0), async ({ key, pair }) => {
          const sk = await keys.raw(pair, 1);
          if (sk === undefined) return;
          checked = true;
          expect(
            await subtle.verify({ name }, key, await signByWebpqc(sk), MSG) ===
              true,
            "The runtime rejected the signature of webpqc.",
          );
        });
      }
      need(checked || undefined);
    }]);
  }
  return run(steps);
}

function probeMlDsa(
  subtle: Subtle,
  name: string,
  lib: Lib | undefined,
): Promise<Record<string, Check>> {
  if (lib === undefined) {
    return probeSignature(subtle, name, "raw-seed", 32, undefined, undefined);
  }
  const n = name.slice("ML-DSA-".length);
  const prefix = `MlDsa${n}`;
  const derive = (seed: Uint8Array): Promise<RawKeyPair> =>
    lib[`derive${prefix}KeyPair`](seed, options(lib, prefix, "KeyGen", true));
  return probeSignature(
    subtle,
    name,
    "raw-seed",
    32,
    {
      keyPair: () => derive(crypto.getRandomValues(new Uint8Array(32))),
      sign: async (sk, context) =>
        await (await lib[`create${prefix}Signer`](
          sk,
          options(lib, prefix, "Sign", true),
        )).sign(
          MSG,
          context === undefined ? undefined : { context },
        ),
      verify: async (pk, sig) =>
        await (await lib[`create${prefix}Verifier`](
          pk,
          options(lib, prefix, "Verify", true),
        )).verify(sig, MSG),
    },
    async (seed) => (await derive(seed))[0],
  );
}

function probeSlhDsa(
  subtle: Subtle,
  name: string,
  lib: Lib | undefined,
): Promise<Record<string, Check>> {
  // Only the verification is done by the TypeScript implementation of
  // webpqc, as its signing takes seconds.
  const [, hash, set] = /^SLH-DSA-(SHA2|SHAKE)-(.+)$/.exec(name)!;
  // 4n octets
  const privateSize = parseInt(set, 10) / 2;
  return probeSignature(
    subtle,
    name,
    "raw-private",
    privateSize,
    lib === undefined ? undefined : {
      keyPair: () => slhDsaKeyPair(lib, hash, set),
      verify: async (pk, sig) =>
        await (await lib[`create${slhDsaId(hash, set)}Verifier`](
          pk,
          options(lib, slhDsaId(hash, set), "Verify", true),
        )).verify(sig, MSG),
    },
    // The private key ends with the public key: PK.seed || PK.root.
    (sk) => Promise.resolve(sk.slice(sk.length / 2)),
  );
}

/**
 * The key pair of a KEM which the runtime has, to probe a pair of methods
 * with. It has only the usages for them, so that a runtime which lacks the
 * other pair does not fail here.
 */
async function anyKemKeys(
  subtle: Subtle,
  usages: string[],
): Promise<[string, CryptoKeyPair]> {
  for (const name of [...ML_KEM.slice(1), ...HYBRID_KEM, ML_KEM[0]]) {
    try {
      return [
        name,
        await subtle.generateKey({ name }, true, usages),
      ];
    } catch {
      // The next one.
    }
  }
  throw new Error("The runtime has no KEM.");
}

async function probeMethods(
  subtle: Subtle,
): Promise<Record<string, Record<string, Check>>> {
  const methods: Record<string, Record<string, Check>> = {};

  methods["encapsulateBits / decapsulateBits"] = await run([
    ["available", () =>
      typeof subtle.encapsulateBits === "function" &&
      typeof subtle.decapsulateBits === "function", true],
    ["works", async () => {
      const [name, keys] = await anyKemKeys(subtle, KEM_USAGES);
      const { sharedKey, ciphertext } = await subtle.encapsulateBits(
        { name },
        keys.publicKey,
      );
      return equal(
        sharedKey,
        await subtle.decapsulateBits({ name }, keys.privateKey, ciphertext),
      );
    }],
  ]);

  methods["encapsulateKey / decapsulateKey"] = await run([
    ["available", () =>
      typeof subtle.encapsulateKey === "function" &&
      typeof subtle.decapsulateKey === "function", true],
    ["works", async () => {
      const [name, keys] = await anyKemKeys(subtle, [
        "encapsulateKey",
        "decapsulateKey",
      ]);
      const aes = { name: "AES-GCM", length: 256 };
      const { sharedKey, ciphertext } = await subtle.encapsulateKey(
        { name },
        keys.publicKey,
        aes,
        true,
        ["encrypt", "decrypt"],
      );
      const key = await subtle.decapsulateKey(
        { name },
        keys.privateKey,
        ciphertext,
        aes,
        true,
        ["encrypt", "decrypt"],
      );
      return equal(
        await subtle.exportKey("raw", sharedKey),
        await subtle.exportKey("raw", key),
      );
    }],
  ]);

  // With a classical key, so that it does not depend on the other features.
  methods["getPublicKey"] = await run([
    ["available", () => typeof subtle.getPublicKey === "function", true],
    ["works", async () => {
      const keys = await subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      );
      const publicKey = await subtle.getPublicKey(keys.privateKey, ["verify"]);
      return equal(
        await subtle.exportKey("raw", publicKey),
        await subtle.exportKey("raw", keys.publicKey),
      );
    }],
  ]);

  methods["SubtleCrypto.supports"] = await run([
    [
      "available",
      () => typeof subtle.constructor.supports === "function",
      true,
    ],
    ["works", () =>
      supportsSays(subtle, "digest", "SHA-256") === true &&
      supportsSays(subtle, "digest", "webpqc-no-such-algorithm") === false],
  ]);

  return methods;
}

/** The name of an algorithm which a method of `subtle` is called with. */
function algorithmNameOf(algorithm: unknown): string | undefined {
  return typeof algorithm === "string"
    ? algorithm
    : (algorithm as { name?: string } | null | undefined)?.name ??
      (algorithm as { algorithm?: { name?: string } } | null | undefined)
        ?.algorithm?.name;
}

/**
 * What webpqc takes of a result of a method of `subtle`, or undefined if it
 * does not take the result and falls back to its TypeScript implementation.
 */
type Taken = (
  // deno-lint-ignore no-explicit-any
  value: any,
) => Uint8Array | undefined | Promise<Uint8Array | undefined>;

/** The sizes of the ciphertexts of ML-KEM and of the hybrid KEMs. */
const CT_SIZES: Record<string, number> = {
  "ML-KEM-512": 768,
  "ML-KEM-768": 1088,
  "ML-KEM-1024": 1568,
  "MLKEM768-X25519": 1120,
  "MLKEM768-P256": 1153,
  "MLKEM1024-P384": 1665,
};

/**
 * The public key of a key pair which `generateKey` gave, which the probe
 * exports itself: the key generation of webpqc was done by the Web
 * Cryptography API only if the public key which it gave is this one. It
 * exports the key pair and falls back to its TypeScript implementation if
 * that fails, whose key pair is another one.
 */
function takenOfKeygen(subtle: Subtle): Taken {
  return async (value) =>
    new Uint8Array(await subtle.exportKey("raw-public", value.publicKey))
      .slice();
}

/**
 * Under the conditions on which `@webpqc/mlkem` and `@webpqc/hybridkem` take
 * a result: the sizes of the parameter set.
 */
function takenOfKem(subtle: Subtle, name: string): Record<string, Taken> {
  return {
    generateKey: takenOfKeygen(subtle),
    getPublicKey: async (key) =>
      new Uint8Array(await subtle.exportKey("raw-public", key)),
    encapsulateBits: (value) => {
      const ct = new Uint8Array(value.ciphertext);
      return new Uint8Array(value.sharedKey).length === 32 &&
          ct.length === CT_SIZES[name]
        ? ct.slice()
        : undefined;
    },
    decapsulateBits: (value) => {
      const ss = new Uint8Array(value);
      return ss.length === 32 ? ss.slice() : undefined;
    },
  };
}

/**
 * Under the conditions on which `@webpqc/mldsa` and `@webpqc/slhdsa` take a
 * result: a key pair which is exported (see takenOfKeygen()), a verification
 * which says `true`, as they do one which says `false` again, and a
 * signature. `@webpqc/slhdsa` does not take every signature, which is seen by
 * comparing the one which it gave (see watchCalls()).
 */
function takenOfSignature(subtle: Subtle): Record<string, Taken> {
  return {
    generateKey: takenOfKeygen(subtle),
    sign: (value) => new Uint8Array(value).slice(),
    verify: (value) => value === true ? new Uint8Array(0) : undefined,
  };
}

/**
 * The note of an operation which webpqc did, although the method which it
 * can delegate it to gave a result: webpqc did not take it.
 */
export const NOT_TAKEN = "its result was not taken";

/**
 * A method of `subtle` which is watched for the calls for an algorithm: what
 * webpqc takes of its results, and, for a component of a hybrid KEM, whether
 * a result is in what webpqc gave (by default, whether it is that).
 */
interface Watch {
  name: string;
  method: string;
  taken: Taken;
  isIn?: (bytes: Uint8Array, output: Uint8Array) => boolean;
}

/** What a watch saw: undefined if the method cannot be watched. */
type Seen = { native: boolean; note?: string } | undefined;

/**
 * Watches methods of `subtle` while `fn`, an operation of webpqc, runs, to
 * see whether webpqc delegates the operation, or a component of it, to them.
 * Returns, for each watch, whether its method gave a result which webpqc
 * took. That the method was called, or even that it gave a result, does not
 * tell that: webpqc falls back to its TypeScript implementation if the call
 * fails, and if it does not take the result. So a result counts only:
 *
 * - if it is one which webpqc takes (`taken`), and
 * - if it is what `fn` returns, which is what webpqc gave for the operation,
 *   or is in it (`isIn`), where that is not deterministic (a ciphertext and a
 *   signature). The TypeScript implementation does not give the same one.
 *
 * If the method was called, but did not do the operation, `note` tells why:
 * its error, or that its result was not taken. Only the calls for the
 * algorithm of the watch count.
 */
async function watchCalls(
  subtle: Subtle,
  watches: Watch[],
  fn: () => Promise<Uint8Array | void>,
  timeout: number,
): Promise<Seen[]> {
  const states = watches.map((w) => ({
    w,
    results: [] as Uint8Array[],
    note: undefined as string | undefined,
    watched: false,
  }));
  // What `taken` has yet to give: it is waited for after `fn`.
  const pending: Promise<void>[] = [];
  const restores: (() => void)[] = [];
  for (const state of states) {
    const { name, method, taken } = state.w;
    // An earlier watch of the same method is called by this one.
    const original = subtle[method];
    // A runtime without the method: webpqc cannot call it.
    state.watched = typeof original !== "function";
    if (state.watched) continue;
    try {
      const own = Object.prototype.hasOwnProperty.call(subtle, method);
      subtle[method] = function (this: unknown, ...args: unknown[]) {
        let result: unknown;
        try {
          result = original.apply(this, args);
        } catch (e: unknown) {
          if (algorithmNameOf(args[0]) === name) state.note = message(e);
          throw e;
        }
        // Only the calls for the algorithm: one which was not waited for
        // any more, as it took too long, may still call for another one.
        if (algorithmNameOf(args[0]) !== name) return result;
        // Before the handlers of webpqc, so that it is known when `fn` ends,
        // but for what `taken` waits for, which is waited for then.
        pending.push(
          Promise.resolve(result).then(async (value) => {
            try {
              const bytes = await taken(value);
              if (bytes !== undefined) state.results.push(bytes);
              else state.note = NOT_TAKEN;
            } catch {
              // Not a result which webpqc takes.
              state.note = NOT_TAKEN;
            }
          }, (e: unknown) => {
            state.note = message(e);
          }),
        );
        return result;
      };
      if (subtle[method] !== original) {
        state.watched = true;
        restores.push(() => {
          if (own) subtle[method] = original;
          else delete subtle[method];
        });
      }
    } catch {
      // It cannot be replaced.
    }
  }
  let output: Uint8Array | void;
  try {
    // So that a call of the runtime which does not settle fails this one,
    // and not the probe.
    output = await withTimeout(fn(), timeout);
    await withTimeout(Promise.all(pending), timeout);
  } finally {
    // The later watches of a method first.
    for (const restore of restores.reverse()) restore();
  }
  return states.map(({ w, results, note, watched }): Seen => {
    if (!watched) return undefined;
    const isIn = w.isIn ?? equal;
    const native = output === undefined
      ? results.length > 0
      : results.some((bytes) => isIn(bytes, output as Uint8Array));
    if (native) return { native };
    // It gave results, but not the one which webpqc gave.
    if (note === undefined && results.length > 0) note = NOT_TAKEN;
    return note === undefined ? { native } : { native, note };
  });
}

/**
 * PK.root of the test key pairs of the parameter sets of SLH-DSA for small
 * signatures, whose SK.seed || SK.prf || PK.seed is 00 01 02 ... (3n octets):
 * what `deriveSlhDsaSha2*KeyPair()` and `deriveSlhDsaShake*KeyPair()` of
 * `@webpqc/slhdsa` give for it. The key pairs are fixed, as generating one
 * takes long in TypeScript. They are not secret, and are used for nothing
 * else.
 */
const SLH_DSA_TEST_ROOTS: Record<string, string> = {
  "SHA2-128s": "990ce6298792b128846a8e4a3a68954c",
  "SHA2-192s": "b6f282ce116ff59bce2d9fc4a67c6031dabdce326c34f541",
  "SHA2-256s":
    "da7163e601352515bc0f06f9f4f44be71a5a65ee9dca5575cf4a7b6d4a87d6e2",
  "SHAKE-128s": "89fd81fdbb5b94129b14761bdc6bf682",
  "SHAKE-192s": "eb247f955d8eca24a5860536c56b2c4d1e8d8e835eb27d2d",
  "SHAKE-256s":
    "27ea444dbc8ca9c169fd484b9e977eb77a4f233550757e025cf180ede7e8839f",
};

/** The test key pair of a parameter set: [publicKey, privateKey]. */
function slhDsaTestKeyPair(
  hash: string,
  set: string,
): [Uint8Array, Uint8Array] {
  const root = SLH_DSA_TEST_ROOTS[`${hash}-${set}`];
  const n = root.length / 2;
  const sk = new Uint8Array(4 * n);
  for (let i = 0; i < 3 * n; i++) sk[i] = i;
  for (let i = 0; i < n; i++) {
    sk[3 * n + i] = parseInt(root.slice(2 * i, 2 * i + 2), 16);
  }
  // PK.seed || PK.root
  return [sk.slice(2 * n), sk];
}

/** Rejects if the promise is not settled in time. */
async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("timed out")), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** Options of the probe. */
export interface ProbeOptions {
  /**
   * Whether to run webpqc with the parameter sets of SLH-DSA for small
   * signatures (default: true). Signing with them in TypeScript takes
   * seconds, which would stop a page which is probed in its main thread.
   */
  slow?: boolean;
}

/**
 * A key pair of the TypeScript implementation of `@webpqc/slhdsa`, which a
 * runtime is checked against: [publicKey, privateKey]. The test one of a
 * parameter set for small signatures, where generating one takes long.
 */
function slhDsaKeyPair(
  lib: Lib,
  hash: string,
  set: string,
): Promise<[Uint8Array, Uint8Array]> {
  return set.endsWith("s")
    ? Promise.resolve(slhDsaTestKeyPair(hash, set))
    : lib[`generate${slhDsaId(hash, set)}KeyPair`](
      options(lib, slhDsaId(hash, set), "KeyGen", true),
    );
}

/**
 * An operation of webpqc: its name, the method of `subtle` which webpqc can
 * delegate it to and what it takes of its result, if there is one, and what
 * does it. That returns what webpqc gave, if it is not deterministic (see
 * watchCalls()). For a hybrid KEM, its components, which are known when the
 * operation is about to run.
 */
type Operation = [
  name: string,
  method: string | undefined,
  taken: Taken | undefined,
  fn: () => Promise<Uint8Array | void>,
  components?: () => Component[],
];

/**
 * A component of a hybrid KEM in an operation: its name, and the watch of
 * the method which webpqc can delegate it to, or else whether the Web
 * Cryptography API did it, which is asked after the operation.
 */
interface Component {
  name: string;
  watch?: Watch;
  done?: () => boolean;
}

/** The functions of a KEM of webpqc, with its default options. */
interface KemFunctions {
  generate(): Promise<RawKeyPair>;
  // deno-lint-ignore no-explicit-any
  encapsulator(pk: Uint8Array): Promise<any>;
  // deno-lint-ignore no-explicit-any
  decapsulator(sk: Uint8Array): Promise<any>;
}

/** The functions of a KEM of webpqc which are named after the prefix. */
function kemFunctionsOf(lib: Lib, prefix: string): KemFunctions {
  const opts = (op: string) => options(lib, prefix, op);
  return {
    generate: () => lib[`generate${prefix}KeyPair`](opts("KeyGen")),
    encapsulator: (pk) => lib[`create${prefix}Encapsulator`](pk, opts("Encap")),
    decapsulator: (sk) => lib[`create${prefix}Decapsulator`](sk, opts("Decap")),
  };
}

/**
 * The operations of a KEM of webpqc, which are the same ones for every KEM.
 * `taken` is given for the one which is in the Web Cryptography API.
 */
function kemOperations(
  kem: KemFunctions,
  taken: Record<string, Taken> | undefined,
): Operation[] {
  let pk: Uint8Array;
  let sk: Uint8Array;
  let ct: Uint8Array;
  let ss: Uint8Array;
  return [
    ["keygen", taken && "generateKey", taken?.generateKey, async () => {
      [pk, sk] = await kem.generate();
      return pk;
    }],
    [
      "encap",
      taken && "encapsulateBits",
      taken?.encapsulateBits,
      async () => {
        const sender = await kem.encapsulator(pk);
        [ct, ss] = await sender.encap();
        return ct;
      },
    ],
    [
      "decap",
      taken && "decapsulateBits",
      taken?.decapsulateBits,
      async () => {
        const recipient = await kem.decapsulator(sk);
        if (!equal(ss, await recipient.decap(ct))) {
          throw new Error("The shared secrets mismatch.");
        }
      },
    ],
  ];
}

/**
 * The operations of a signature algorithm of webpqc, which are the same ones
 * for every signature algorithm, but that the ones with a context are left
 * out for one which has none. `taken` is given for the one which is in the
 * Web Cryptography API. A signer and a verifier do them all, as in an
 * application. Each operation calls webpqc once, so that a call of `subtle`
 * which is seen is one of that operation.
 */
function signatureOperations(
  lib: Lib,
  prefix: string,
  taken: Record<string, Taken> | undefined,
  withContext: boolean,
): Operation[] {
  let pk: Uint8Array;
  let sk: Uint8Array;
  // deno-lint-ignore no-explicit-any
  let signer: any;
  // deno-lint-ignore no-explicit-any
  let verifier: any;
  let sig: Uint8Array;
  const opts = (op: string) => options(lib, prefix, op);
  const sign = taken && "sign";
  const verify = taken && "verify";
  const operations: Operation[] = [
    ["keygen", taken && "generateKey", taken?.generateKey, async () => {
      [pk, sk] = await lib[`generate${prefix}KeyPair`](opts("KeyGen"));
      return pk;
    }],
    ["sign", sign, taken?.sign, async () => {
      signer = await lib[`create${prefix}Signer`](sk, opts("Sign"));
      sig = await signer.sign(MSG);
      return sig;
    }],
    ["verify", verify, taken?.verify, async () => {
      verifier = await lib[`create${prefix}Verifier`](pk, opts("Verify"));
      if (!(await verifier.verify(sig, MSG))) {
        throw new Error("The signature was rejected.");
      }
    }],
  ];
  if (withContext) {
    const opts = { context: CONTEXT };
    operations.push(
      ["sign-context", sign, taken?.sign, async () => {
        sig = await signer.sign(MSG, opts);
        return sig;
      }],
      ["verify-context", verify, taken?.verify, async () => {
        if (!(await verifier.verify(sig, MSG, opts))) {
          throw new Error("The signature was rejected.");
        }
      }],
    );
  }
  return operations;
}

/**
 * The operations of a hybrid KEM of webpqc (see kemOperations()), with its
 * components: which of them the Web Cryptography API did is seen where the
 * hybrid KEM is not delegated to it.
 *
 * - ML-KEM: as for ML-KEM (see takenOfKem()), where its ciphertext is the
 *   one in the ciphertext of the hybrid KEM. `deriveMlKem*KeyPair()` of
 *   `@webpqc/mlkem` can use `getPublicKey` for the ML-KEM public key prefix.
 * - X25519: unless the X25519 of `@webpqc/hybridkem` in TypeScript, which it
 *   is given, was called.
 * - ECDH: always, which `@webpqc/hybridkem` has only in the API.
 */
function hybridKemOperations(
  subtle: Subtle,
  mlkem: Lib,
  hybridkem: Lib,
  name: string,
): Operation[] {
  const [n, t] = HYBRID_COMPONENTS[name];
  const pq = `ML-KEM-${n}`;
  let calls = 0;
  const kem = hybridKemOf(mlkem, hybridkem, name, false, () => calls++);
  const traditional = (): Component => {
    if (t !== "X25519") {
      return { name: `ECDH ${t.replace("P", "P-")}`, done: () => true };
    }
    const before = calls;
    return { name: t, done: () => calls === before };
  };
  const taken = takenOfKem(subtle, pq);
  const size = CT_SIZES[pq];
  const watch = (method: string, isIn?: Watch["isIn"]): Component => ({
    name: pq,
    watch: { name: pq, method, taken: taken[method], isIn },
  });
  const components: Record<string, () => Component[]> = {
    keygen: () => [
      watch(
        "getPublicKey",
        (pk, output) => equal(pk, output.subarray(0, pk.length)),
      ),
      traditional(),
    ],
    // ct = ct_PQ || ct_T
    encap: () => [
      watch(
        "encapsulateBits",
        (ct, output) => equal(ct, output.subarray(0, size)),
      ),
      traditional(),
    ],
    decap: () => [watch("decapsulateBits"), traditional()],
  };
  return kemOperations(kem, takenOfKem(subtle, name)).map((
    [operation, method, taken, fn],
  ) => [operation, method, taken, fn, components[operation]]);
}

/** The note of what a watch saw, if there is one. */
function noteOfSeen(seen: { note?: string }): { note?: string } {
  return seen.note === undefined ? {} : { note: seen.note };
}

/**
 * Who did an operation which the method did not: the package, with the
 * components of a hybrid KEM which the Web Cryptography API did, if it is
 * one. `seen` is what the watches of the components saw, in their order.
 */
function withComponents(
  components: Component[],
  seen: Seen[],
): Pick<WebpqcOperation, "by" | "components"> {
  if (components.length === 0) return { by: "typescript" };
  const done: Record<string, boolean> = {};
  let i = 0;
  for (const c of components) {
    if (c.watch === undefined) {
      done[c.name] = c.done?.() ?? false;
      continue;
    }
    const s = seen[i++];
    if (s === undefined) return { by: "unknown" };
    done[c.name] = s.native;
  }
  return {
    by: Object.values(done).includes(true) ? "components" : "typescript",
    components: done,
  };
}

/**
 * How webpqc behaves with its default options: which of its operations it
 * delegates to the Web Cryptography API.
 */
async function probeWebpqc(
  subtle: Subtle | undefined,
  libs: Libs,
  slow: boolean,
): Promise<Record<string, WebpqcResult>> {
  const result: Record<string, WebpqcResult> = {};
  // Each operation by itself, so that it is seen which ones are delegated.
  const record = async (
    name: string,
    list: Operation[],
    timeout = TIMEOUT_MS,
  ) => {
    const operations: Record<string, WebpqcOperation> = {};
    let error: string | undefined;
    for (const [operation, method, taken, fn, componentsOf] of list) {
      const of = method === undefined ? {} : { method };
      if (error !== undefined) {
        operations[operation] = { ...of, by: "not-run" };
        continue;
      }
      try {
        if (
          subtle === undefined || method === undefined || taken === undefined
        ) {
          await withTimeout(fn(), timeout);
          operations[operation] = { ...of, by: "typescript" };
          continue;
        }
        const components = componentsOf?.() ?? [];
        const [seen, ...seenOf] = await watchCalls(
          subtle,
          [
            { name, method, taken },
            ...components.flatMap((c) =>
              c.watch === undefined ? [] : [c.watch]
            ),
          ],
          fn,
          timeout,
        );
        operations[operation] = seen === undefined
          ? { method, by: "unknown" }
          : seen.native
          ? { method, by: "native" }
          : {
            method,
            ...withComponents(components, seenOf),
            ...noteOfSeen(seen),
          };
      } catch (e: unknown) {
        error = message(e);
        operations[operation] = { ...of, by: "failed", note: error };
      }
    }
    if (error !== undefined) {
      result[name] = { works: false, native: null, operations, error };
      return;
    }
    // Of the operations which webpqc can delegate.
    const by = Object.values(operations).filter((o) => o.method !== undefined)
      .map((o) => o.by);
    result[name] = {
      works: true,
      native: by.includes("unknown")
        ? null
        : by.length > 0 && by.every((v) => v === "native")
        ? true
        : by.includes("native") || by.includes("components")
        ? "partial"
        : false,
      operations,
    };
  };
  const { mlkem, mldsa, slhdsa, fndsa, hqc, hybridkem } = libs;
  if (mlkem !== undefined) {
    for (const name of ML_KEM) {
      const n = name.slice("ML-KEM-".length);
      await record(
        name,
        kemOperations(
          kemFunctionsOf(mlkem, `MlKem${n}`),
          takenOfKem(subtle, name),
        ),
      );
    }
  }
  if (mldsa !== undefined) {
    for (const name of ML_DSA) {
      const n = name.slice("ML-DSA-".length);
      await record(
        name,
        signatureOperations(mldsa, `MlDsa${n}`, takenOfSignature(subtle), true),
      );
    }
  }
  if (slhdsa !== undefined) {
    for (const hash of SLH_DSA_HASHES) {
      for (const set of SLH_DSA_SETS) {
        const name = `SLH-DSA-${hash}-${set}`;
        if (set.endsWith("s") && !slow) {
          result[name] = { works: null, native: null, notRun: true };
          continue;
        }
        await record(
          name,
          signatureOperations(
            slhdsa,
            slhDsaId(hash, set),
            takenOfSignature(subtle),
            true,
          ),
          set.endsWith("s") ? SLOW_TIMEOUT_MS : TIMEOUT_MS,
        );
      }
    }
  }
  if (mlkem !== undefined && hybridkem !== undefined) {
    for (const name of HYBRID_KEM) {
      await record(
        name,
        subtle === undefined
          ? kemOperations(hybridKemOf(mlkem, hybridkem, name, false), undefined)
          : hybridKemOperations(subtle, mlkem, hybridkem, name),
      );
    }
  }
  // Not in the Web Cryptography API: webpqc has nothing to delegate to.
  if (fndsa !== undefined) {
    for (const n of ["512", "1024"]) {
      await record(
        `FN-DSA-${n}`,
        signatureOperations(fndsa, `FnDsa${n}`, undefined, false),
      );
    }
  }
  if (hqc !== undefined) {
    for (const n of ["1", "3", "5"]) {
      await record(
        `HQC-${n}`,
        kemOperations(kemFunctionsOf(hqc, `Hqc${n}`), undefined),
      );
    }
  }
  return result;
}

function detectRuntime(): Runtime {
  const g = globalThis as {
    Deno?: { version?: { deno: string } };
    Bun?: { version?: string };
    process?: {
      versions?: { node?: string; llrt?: string; electron?: string };
    };
    navigator?: { userAgent?: unknown };
    document?: unknown;
  };
  const ua = typeof g.navigator?.userAgent === "string"
    ? g.navigator.userAgent
    : undefined;
  const versions = g.process?.versions;
  if (g.Deno?.version) return { name: "Deno", version: g.Deno.version.deno };
  if (g.Bun?.version) return { name: "Bun", version: g.Bun.version };
  if (versions?.llrt) return { name: "LLRT", version: versions.llrt };
  if (ua === "Cloudflare-Workers") {
    return { name: "Cloudflare Workers", version: "" };
  }
  // Electron which is run as Node.js names both.
  if (versions?.electron && !g.document) {
    return { name: "Electron", version: versions.electron };
  }
  if (versions?.node && !g.document) {
    return { name: "Node.js", version: versions.node };
  }
  return { name: "Browser", version: "", userAgent: ua };
}

/**
 * Probes the runtime.
 *
 * `libs` has the packages of webpqc, each of which is optional: with them,
 * the native implementations are also checked against the TypeScript ones,
 * and the behavior of webpqc is reported.
 */
export async function probe(
  libs: Libs = {},
  options: ProbeOptions = {},
): Promise<ProbeResult> {
  const subtle: Subtle | undefined = globalThis.crypto?.subtle;
  const features: Record<string, Feature> = {};
  const add = (
    name: string,
    operation: string,
    checks: Record<string, Check>,
  ) => {
    features[name] = { native: summarize(checks), checks };
    const says = supportsSays(subtle, operation, name);
    if (says !== undefined) features[name].supports = says;
  };
  if (subtle !== undefined) {
    for (const name of ML_KEM) {
      add(name, "encapsulateBits", await probeMlKem(subtle, name, libs.mlkem));
    }
    for (const name of ML_DSA) {
      add(name, "sign", await probeMlDsa(subtle, name, libs.mldsa));
    }
    for (const name of SLH_DSA) {
      add(name, "sign", await probeSlhDsa(subtle, name, libs.slhdsa));
    }
    for (const name of HYBRID_KEM) {
      add(name, "encapsulateBits", await probeHybridKem(subtle, name, libs));
    }
    for (const [name, checks] of Object.entries(await probeMethods(subtle))) {
      features[name] = { native: summarize(checks), checks };
    }
  }
  return {
    probeVersion: PROBE_VERSION,
    probedAt: new Date().toISOString(),
    // Not defined if the probe runs without the build.
    ...(typeof __WEBPQC_SOURCE__ === "undefined"
      ? {}
      : { source: __WEBPQC_SOURCE__ }),
    runtime: detectRuntime(),
    features,
    webpqc: await probeWebpqc(subtle, libs, options.slow ?? true),
  };
}
