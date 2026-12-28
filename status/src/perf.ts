/**
 * The performance which the page shows, taken from the results of the
 * performance benchmark (bench/perf) on each runtime which it ran in
 * (Chrome, Node.js, Deno and Bun): that of `@webpqc/*` in TypeScript (with
 * the fallbacks, forced), of `@webpqc/*` without a fallback (native-only),
 * which the Web Cryptography API of the runtime does, and of `@oqs/liboqs-js`
 * (liboqs compiled to WebAssembly).
 *
 * The page also shows the comparison of the first two by the length of the
 * message, from the results of the benchmark with `--by-message`: they have
 * a row for each length, and nothing of `@oqs/liboqs-js`.
 *
 * The benchmark also measures the traditional algorithms (ECDSA, Ed25519,
 * ECDH and X25519) in the Web Cryptography API of the runtime, in the same
 * run: the page compares the post-quantum ones with them, the hybrid KEMs
 * of `@webpqc/hybridkem` among them.
 */

import { readFile, writeFile } from "node:fs/promises";

/** The speed of an operation. */
export interface Speed {
  /** Operations per second. */
  hz: number;
  /** Mean time per operation, in milliseconds. */
  mean: number;
  /** Relative margin of error of the mean (95%), in percent, if known. */
  rme: number | null;
}

/** An operation with one parameter set. */
export interface PerfRow {
  /** The suite of the benchmark, e.g. `mlkem768`. */
  id: string;
  /** The parameter set, e.g. `ML-KEM-768`. */
  label: string;
  /** keygen, encap, decap, import+encap, sign, verify, import+sign, ... */
  op: string;
  /**
   * The length of the message in bytes, in the comparison by it, which has
   * a row for each of {@link PerfData.messages}.
   */
  message?: number;
  /** `@webpqc/*` in TypeScript (`forceFallback: true`). */
  ts: Speed;
  /**
   * `@webpqc/*` without a fallback, which the Web Cryptography API does.
   * Absent where the runtime does not have the operation, and for key
   * generation in the results of an earlier benchmark, which did not measure
   * it.
   */
  native?: Speed;
  /** Absent for an algorithm which liboqs does not implement as webpqc does. */
  wasm?: Speed;
}

/**
 * An operation of a traditional algorithm, which the Web Cryptography API of
 * the runtime did.
 */
export interface TraditionalRow {
  /** The suite of the benchmark: ecdsap256, ed25519, ecdhp256 or x25519. */
  id: string;
  /** The algorithm, e.g. `ECDSA P-256`. */
  label: string;
  /**
   * keygen, sign and verify, or keygen, encap and decap: a key agreement is
   * measured as the key encapsulation mechanism which it makes.
   */
  op: string;
  speed: Speed;
}

/** The runner of GitHub Actions which ran the benchmark. */
export interface Runner {
  /** `github-hosted` or `self-hosted`. */
  environment: string;
  /** The image of a hosted runner, e.g. `ubuntu24 20261130.1`. */
  image?: string;
  /** The page of the workflow run. */
  url: string;
}

/** How long each operation was measured. */
export interface Timing {
  /** Measurement time per library and operation, in milliseconds. */
  time: number;
  /** Warm-up time before it, in milliseconds. */
  warmup: number;
  /** The rounds which the measurement is split into. */
  rounds: number;
  /** The length of the message which is signed, in bytes. */
  message: number;
}

/** The runtime which ran the benchmark. */
export interface PerfRuntime {
  /** `chrome`, `node`, `deno` or `bun`. */
  id: string;
  /** e.g. `Chrome`, `Node.js`, `Deno` and `Bun`. */
  name: string;
  version: string;
}

/** The order of the runtimes on the page. */
export const PERF_RUNTIMES: readonly string[] = [
  "chrome",
  "node",
  "deno",
  "bun",
];

/** perf.json of the page: a run for each runtime, in that order. */
export interface PerfFile {
  runs: PerfData[];
}

/** The results of the benchmark on one runtime. */
export interface PerfData {
  runtime: PerfRuntime;
  /**
   * The date of the results, YYYY-MM-DD (UTC), which the benchmark recorded.
   * Absent for the results of an earlier benchmark, which did not.
   */
  measuredAt?: string;
  /** The revision of the repository which was measured. */
  revision: string;
  platform: string;
  /**
   * The operating system, e.g. `Ubuntu 24.04.3 LTS`, and the release of its
   * kernel, if the benchmark recorded them.
   */
  os?: string;
  kernel?: string;
  cpu: string;
  /**
   * The instruction set extensions of the processor which matter to the
   * numbers, e.g. `AVX2`, if the benchmark recorded them: it does where it
   * can tell them.
   */
  cpuFeatures?: string[];
  /** Logical cores, if the benchmark recorded them. */
  cores?: number;
  /** Total memory in bytes, if the benchmark recorded it. */
  memory?: number;
  /** Absent if the benchmark did not run on GitHub Actions. */
  runner?: Runner;
  /** Absent if the benchmark did not record all of it. */
  timing?: Timing;
  liboqsVersion: string;
  /**
   * The lengths of the message in bytes, in order, of the comparison by
   * them: undefined for the other results.
   */
  messages?: number[];
  rows: PerfRow[];
  /**
   * The traditional algorithms which the runtime has. Absent in the
   * comparison by the length of the message, and for the results of an
   * earlier benchmark, which did not measure them.
   */
  traditional?: TraditionalRow[];
}

const TS = "@webpqc";
const NATIVE = "@webpqc/native";
/** The name of {@link NATIVE} in the results of an earlier benchmark. */
const NATIVE_BEFORE = "@webpqc/webcrypto";
const WASM = "@oqs/liboqs-js";
/** The Web Cryptography API by itself, in the traditional suites. */
const WEB_CRYPTO = "webcrypto";

/** The part of results.json of the benchmark which is read. */
interface BenchResults {
  meta: {
    measuredAt?: string;
    revision: string;
    /**
     * Absent for the results of an earlier benchmark, which ran on Node.js
     * only.
     */
    runtime?: PerfRuntime;
    node: string;
    platform: string;
    os?: string;
    kernel?: string;
    cpu: string;
    cpuFeatures?: string[];
    cores?: number;
    memory?: number;
    runner?: Runner;
    time?: number;
    warmup?: number;
    rounds?: number;
    message?: number;
    /** The results of the benchmark with `--by-message` only. */
    messages?: number[];
    liboqsVersion: string;
  };
  results: {
    id: string;
    label: string;
    op: string;
    message?: number;
    stats: Record<string, Speed | undefined>;
  }[];
}

/** A length in bytes. */
function isLength(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

/** The timing of the benchmark, if the results have all of it. */
function timing(meta: BenchResults["meta"]): Timing | undefined {
  const { time, warmup, rounds, message } = meta;
  const all = [time, warmup, rounds, message];
  if (!all.every((n) => typeof n === "number" && Number.isFinite(n))) {
    return undefined;
  }
  return { time, warmup, rounds, message } as Timing;
}

function speed(s: Speed): Speed {
  return { hz: s.hz, mean: s.mean, rme: s.rme ?? null };
}

/**
 * Reads the results of the benchmark at `path`: those of its comparison by
 * the length of the message if `byMessage`, and not those otherwise. Returns
 * undefined if it does not exist. Results which cannot be read, and those of
 * the other kind, are an error.
 */
async function readPerfData(
  path: string,
  byMessage: boolean,
): Promise<PerfData | undefined> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (e: unknown) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw e;
  }
  const bench = JSON.parse(text) as BenchResults;
  if (bench.meta === undefined || !Array.isArray(bench.results)) {
    throw new Error(`${path} has no results.`);
  }
  const { messages } = bench.meta;
  if ((messages !== undefined) !== byMessage) {
    throw new Error(
      byMessage
        ? `${path} is not of the benchmark with --by-message.`
        : `${path} is of the benchmark with --by-message.`,
    );
  }
  if (
    messages !== undefined &&
    !(Array.isArray(messages) && messages.every(isLength))
  ) {
    throw new Error(`${path} has no lengths of the message.`);
  }
  const rows: PerfRow[] = [];
  const traditional: TraditionalRow[] = [];
  for (const result of bench.results) {
    const webCrypto = result.stats[WEB_CRYPTO];
    if (webCrypto !== undefined) {
      traditional.push({
        id: result.id,
        label: result.label,
        op: result.op,
        speed: speed(webCrypto),
      });
      continue;
    }
    const ts = result.stats[TS];
    if (ts === undefined) continue;
    const native = result.stats[NATIVE] ?? result.stats[NATIVE_BEFORE];
    const wasm = result.stats[WASM];
    if (byMessage && !isLength(result.message)) {
      throw new Error(`${path} has a result without its message length.`);
    }
    rows.push({
      id: result.id,
      label: result.label,
      op: result.op,
      ...(byMessage ? { message: result.message } : {}),
      ts: speed(ts),
      ...(native ? { native: speed(native) } : {}),
      ...(wasm ? { wasm: speed(wasm) } : {}),
    });
  }
  const { meta } = bench;
  const measured = timing(meta);
  const runtime = meta.runtime ??
    { id: "node", name: "Node.js", version: meta.node };
  if (!PERF_RUNTIMES.includes(runtime.id)) {
    throw new Error(`${path} has the results of ${runtime.name}.`);
  }
  return {
    runtime: { id: runtime.id, name: runtime.name, version: runtime.version },
    // Not the time of the file, which a copy changes.
    ...(meta.measuredAt === undefined
      ? {}
      : { measuredAt: meta.measuredAt.slice(0, 10) }),
    revision: meta.revision,
    platform: meta.platform,
    ...(meta.os === undefined ? {} : { os: meta.os }),
    ...(meta.kernel === undefined ? {} : { kernel: meta.kernel }),
    cpu: meta.cpu,
    ...(Array.isArray(meta.cpuFeatures)
      ? { cpuFeatures: meta.cpuFeatures.map(String) }
      : {}),
    ...(meta.cores === undefined ? {} : { cores: meta.cores }),
    ...(meta.memory === undefined ? {} : { memory: meta.memory }),
    ...(meta.runner === undefined ? {} : { runner: meta.runner }),
    ...(measured === undefined ? {} : { timing: measured }),
    liboqsVersion: meta.liboqsVersion,
    ...(messages === undefined ? {} : { messages }),
    rows,
    ...(traditional.length === 0 ? {} : { traditional }),
  };
}

/**
 * Writes the performance of the benchmark at `paths`, on a runtime each, to
 * `out`: that of its comparison by the length of the message if `byMessage`.
 * A path which does not exist is left out, and returned. Without any
 * results, it writes nothing: the page then shows no performance. Results
 * which cannot be read, those of the other kind, and two of the same runtime,
 * are an error.
 */
export async function writePerfData(
  paths: readonly string[],
  out: string,
  byMessage = false,
): Promise<{ missing: string[] }> {
  const missing: string[] = [];
  const runs: PerfData[] = [];
  for (const path of paths) {
    const data = await readPerfData(path, byMessage);
    if (data === undefined) {
      missing.push(path);
      continue;
    }
    const twice = runs.find((run) => run.runtime.id === data.runtime.id);
    if (twice !== undefined) {
      throw new Error(`Two results of ${data.runtime.name}: ${path}`);
    }
    runs.push(data);
  }
  if (runs.length > 0) {
    runs.sort((a, b) =>
      PERF_RUNTIMES.indexOf(a.runtime.id) - PERF_RUNTIMES.indexOf(b.runtime.id)
    );
    const file: PerfFile = { runs };
    await writeFile(out, JSON.stringify(file) + "\n");
  }
  return { missing };
}
