/**
 * The sizes of the bundles which the page shows, taken from the results of
 * the bundle size benchmark (bench/bundle): those of `@webpqc/*` with the
 * TypeScript fallbacks and without them (native-only), of an application
 * which only calls the Web Cryptography API, and of `@oqs/liboqs-js` (liboqs
 * compiled to WebAssembly), bundled with esbuild.
 */

import { readFile, writeFile } from "node:fs/promises";

/** The sizes of a bundle, in bytes. */
export interface Sizes {
  min: number;
  gzip: number;
  brotli: number;
}

/** A minimal application which does one operation with one parameter set. */
export interface BundleRow {
  /** The suite of the benchmark, e.g. `mlkem768`. */
  id: string;
  /** The parameter set, e.g. `ML-KEM-768`. */
  label: string;
  /** keygen, encap, decap, sign or verify. */
  role: string;
  /** `@webpqc/*` with the TypeScript fallback of the operation. */
  webpqc: Sizes;
  /**
   * `@webpqc/*` without a fallback, which has nothing of the TypeScript
   * implementation. Absent for an algorithm which the Web Cryptography API
   * does not have, and in the results of an earlier benchmark.
   */
  nativeOnly?: Sizes;
  /**
   * Whether the bundle of `nativeOnly` was only measured: the runtime which
   * verifies the bundles could not run it.
   */
  nativeOnlyUnverified?: true;
  /**
   * The application with the Web Cryptography API alone, without a library.
   * Absent for an algorithm which the benchmark does not measure
   * with it.
   */
  native?: Sizes;
  /** Absent for an algorithm which liboqs does not implement as webpqc does. */
  wasm?: Sizes;
}

/** bundle.json of the page. */
export interface BundleData {
  /**
   * The date of the results, YYYY-MM-DD (UTC), which the benchmark recorded.
   * Absent for the results of an earlier benchmark, which did not.
   */
  measuredAt?: string;
  /** The revision of the repository which was measured. */
  revision: string;
  /** esbuild and its options. */
  bundler: string;
  /**
   * The Node.js which bundled, and ran the bundles to check them. Absent if
   * the benchmark did not record it.
   */
  node?: string;
  liboqsVersion: string;
  /** Whether the bundles were checked by running them against each other. */
  verified: boolean;
  rows: BundleRow[];
}

/** The bundler whose results the page shows. */
const BUNDLER = "esbuild";
const WASM = "@oqs/liboqs-js";
const NATIVE = "webcrypto";
const NATIVE_ONLY = "@webpqc/native";

/** The part of results.json of the benchmark which is read. */
interface BenchResults {
  meta: {
    measuredAt?: string;
    revision: string;
    verified: boolean;
    bundlers: Record<string, string | undefined>;
    liboqsVersion: string;
    node?: string;
  };
  results: {
    id: string;
    label: string;
    role: string;
    unverified?: string[];
    sizes: Record<string, Record<string, Sizes | undefined> | undefined>;
  }[];
}

function sizes(s: Sizes): Sizes {
  return { min: s.min, gzip: s.gzip, brotli: s.brotli };
}

/**
 * Writes the sizes of the bundles of the benchmark to `out`. Returns false,
 * without writing, if `path` does not exist: the page then shows no sizes.
 * Results which cannot be read, or which have no results of esbuild, are an
 * error.
 */
export async function writeBundleData(
  path: string,
  out: string,
): Promise<boolean> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (e: unknown) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw e;
  }
  const bench = JSON.parse(text) as BenchResults;
  const bundler = bench.meta?.bundlers?.[BUNDLER];
  if (bundler === undefined || !Array.isArray(bench.results)) {
    throw new Error(`${path} has no results of ${BUNDLER}.`);
  }
  const rows: BundleRow[] = [];
  for (const result of bench.results) {
    const bySize = result.sizes[BUNDLER];
    const webpqc = bySize?.["@webpqc"];
    if (webpqc === undefined) continue;
    const wasm = bySize?.[WASM];
    const native = bySize?.[NATIVE];
    const nativeOnly = bySize?.[NATIVE_ONLY];
    rows.push({
      id: result.id,
      label: result.label,
      role: result.role,
      webpqc: sizes(webpqc),
      ...(nativeOnly ? { nativeOnly: sizes(nativeOnly) } : {}),
      ...(nativeOnly && result.unverified?.includes(NATIVE_ONLY)
        ? { nativeOnlyUnverified: true as const }
        : {}),
      ...(native ? { native: sizes(native) } : {}),
      ...(wasm ? { wasm: sizes(wasm) } : {}),
    });
  }
  const data: BundleData = {
    // Not the time of the file, which a copy changes.
    ...(bench.meta.measuredAt === undefined
      ? {}
      : { measuredAt: bench.meta.measuredAt.slice(0, 10) }),
    revision: bench.meta.revision,
    bundler,
    ...(bench.meta.node === undefined ? {} : { node: bench.meta.node }),
    liboqsVersion: bench.meta.liboqsVersion,
    verified: bench.meta.verified,
    rows,
  };
  await writeFile(out, JSON.stringify(data) + "\n");
  return true;
}
