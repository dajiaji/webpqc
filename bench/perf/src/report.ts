/**
 * Result types and output formatting (console table / Markdown).
 */

import { OP_DESCRIPTIONS } from "./bench.ts";
import type { Stats } from "./bench.ts";
import { LIBS, libsOfOp } from "./libs.ts";
import type { Lib, LibId } from "./libs.ts";
import type { RuntimeInfo } from "./runtimes.ts";
import { SUITES } from "./suites.ts";
import type { Op } from "./suites.ts";

/** A value for each library which implements the algorithm of a suite. */
export type ByLib<T> = Partial<Record<LibId, T>>;

export interface Result {
  id: string;
  label: string;
  op: Op;
  packages: ByLib<string[]>;
  stats: ByLib<Stats>;
}

/** A runner of GitHub Actions, from the variables which it sets. */
export interface Runner {
  /** `github-hosted` or `self-hosted` (`RUNNER_ENVIRONMENT`). */
  environment: string;
  /** The image of a hosted runner, e.g. `ubuntu24 20261130.1`. */
  image?: string;
  /** The page of the workflow run. */
  url: string;
}

export interface Meta {
  /** When the benchmark finished, as an ISO 8601 time (UTC). */
  measuredAt: string;
  revision: string;
  build: string;
  nobleVersion: string;
  liboqsVersion: string;
  /** The version of `jose` (panva/jose). */
  panvaVersion: string;
  /** The runtime which ran the measurement. */
  runtime: RuntimeInfo;
  /** The Node.js which ran the tool, and the measurement if `runtime` is it. */
  node: string;
  platform: string;
  /** The operating system, e.g. `Ubuntu 24.04.3 LTS`. */
  os: string;
  /** The release of its kernel. */
  kernel: string;
  cpu: string;
  /**
   * The instruction set extensions of the processor which matter to the
   * numbers, e.g. `AVX2`: undefined where they are not known.
   */
  cpuFeatures?: string[];
  /** The number of logical cores which Node.js can use. */
  cores: number;
  /** Total memory of the machine, in bytes. */
  memory: number;
  /** The CI runner which ran the benchmark, if it ran on GitHub Actions. */
  runner?: Runner;
  /** Measurement time per library, suite and operation (ms). */
  time: number;
  /** Warm-up time per library, suite and operation (ms). */
  warmup: number;
  /** Number of alternating measurement rounds. */
  rounds: number;
  /** Length in bytes of the message which is signed. */
  message: number;
}

/**
 * The library which the others are compared with, and the native-only variant
 * of it.
 */
const [BASE, NATIVE]: readonly Lib[] = LIBS;

/**
 * The libraries which a report of the operation has a column for, and those
 * of them which the first one is compared with.
 */
function columns(op: Op): { libs: readonly Lib[]; others: readonly Lib[] } {
  const libs = libsOfOp(op, SUITES);
  return { libs, others: libs.filter((lib) => lib.id !== BASE.id) };
}

/**
 * Two libraries which are compared with each other as well, where a report
 * has both: they sign and verify with the Web Cryptography API alike, so
 * the difference is that of the JOSE layers.
 */
const PAIRS: readonly (readonly [LibId, LibId])[] = [
  ["@webpqc/native", "jose"],
];

/** The pairs of {@link PAIRS} which are among the libraries, as libraries. */
function pairs(libs: readonly Lib[]): (readonly [Lib, Lib])[] {
  return PAIRS.flatMap(([a, b]) => {
    const pair = [a, b].map((id) => libs.find((lib) => lib.id === id));
    return pair[0] && pair[1] ? [[pair[0], pair[1]] as const] : [];
  });
}

/** For a library which does not implement the algorithm. */
const NONE = "-";

const ops = (hz: number): string =>
  hz >= 100
    ? Math.round(hz).toLocaleString("en-US")
    : hz.toLocaleString("en-US", { maximumFractionDigits: 2 });
const time = (ms: number): string =>
  ms >= 1000
    ? `${(ms / 1000).toFixed(2)} s`
    : ms >= 1
    ? `${ms.toFixed(2)} ms`
    : `${(ms * 1000).toFixed(1)} µs`;
const pct = (v: number | null): string =>
  v === null ? "±n/a" : `±${v.toFixed(1)}%`;
const pkgs = (list: string[] | undefined): string =>
  list === undefined ? NONE : list.map((p) => `\`${p}\``).join(" + ");

/**
 * `<base> ops/s / <lib> ops/s`, where `base` is webpqc (TS fallback) by
 * default.
 */
export function ratio(r: Result, lib: LibId, base: LibId = BASE.id): string {
  const a = r.stats[base];
  const other = r.stats[lib];
  if (a === undefined || other === undefined) return NONE;
  return (a.hz / other.hz).toFixed(2);
}

export function printTable(results: Result[], opList: readonly Op[]): void {
  for (const op of opList) {
    const rows = results.filter((r) => r.op === op);
    if (rows.length === 0) continue;
    const { libs, others } = columns(op);
    console.log(`\n${op}: ${OP_DESCRIPTIONS[op]} (ops/s)`);
    console.table(rows.map((r) => {
      const row: Record<string, string> = { suite: r.id };
      for (const lib of libs) {
        const s = r.stats[lib.id];
        row[lib.name] = s === undefined ? NONE : `${ops(s.hz)} ${pct(s.rme)}`;
      }
      for (const lib of others) {
        row[`vs ${lib.name}`] = ratio(r, lib.id);
      }
      for (const [a, b] of pairs(libs)) {
        row[`${a.name} vs ${b.name}`] = ratio(r, b.id, a.id);
      }
      return row;
    }));
  }
}

export function toMarkdown(
  results: Result[],
  meta: Meta,
  opList: readonly Op[],
): string {
  const lines = [
    "# Performance benchmark",
    "",
    `- ${BASE.name}: \`@webpqc/mlkem\`, \`@webpqc/mldsa\`, \`@webpqc/hqc\`, \`@webpqc/slhdsa\` and \`@webpqc/fndsa\`, repository sources @ \`${meta.revision}\`, with the TypeScript fallback of each operation and \`forceFallback: true\`: the TypeScript implementation, which is what an application that bundles the fallbacks runs where the runtime does not have the algorithm`,
    `- ${NATIVE.name}: \`@webpqc/mlkem\`, \`@webpqc/mldsa\` and \`@webpqc/slhdsa\` with no fallback, which the Web Cryptography API of the runtime does all of: what an application that bundles none of the TypeScript implementation runs; ML-KEM, ML-DSA and SLH-DSA only`,
    `- noble: \`@noble/post-quantum@${meta.nobleVersion}\``,
    `- liboqs (wasm): \`@oqs/liboqs-js@${meta.liboqsVersion}\`, liboqs compiled to WebAssembly`,
    `- JOSE suites (\`jws-*\`, \`jwt-*\`, \`import+jwt-*\` and \`thumbprint\`): ${BASE.name} and ${NATIVE.name} are \`@webpqc/jose\` with the signers and the verifiers of \`@webpqc/mldsa\`, with \`forceFallback: true\` and no fallback; a key is a JWK`,
    `- panva/jose: \`jose@${meta.panvaVersion}\`, which signs and verifies with the Web Cryptography API of the runtime; the JOSE suites only`,
    `- Runtime: ${meta.runtime.name} ${meta.runtime.version} (${meta.platform}), ${meta.cpu}${
      meta.cpuFeatures?.length ? ` (${meta.cpuFeatures.join(", ")})` : ""
    }, ${meta.cores} logical cores, ${
      (meta.memory / 2 ** 30).toFixed(1)
    } GiB memory`,
    `- OS: ${meta.os}, kernel ${meta.kernel}`,
    ...(meta.runner === undefined ? [] : [
      `- Runner: GitHub Actions (${meta.runner.environment}${
        meta.runner.image === undefined ? "" : `, image ${meta.runner.image}`
      }), ${meta.runner.url}`,
    ]),
    `- Build: ${meta.build}; \`@oqs/liboqs-js\` is loaded from \`node_modules\`${
      meta.runtime.id === "node"
        ? ""
        : `; the tool runs on Node.js ${meta.node}`
    }`,
    `- ${meta.time} ms per library, in ${meta.rounds} alternating round(s) of ${+(meta
      .time / meta.rounds).toFixed(
        1,
      )} ms, after ${meta.warmup} ms warm-up; a warm-up and a round have at least one iteration each; message ${meta.message} bytes`,
    "- ops/s = 1000 / mean, with the relative margin of error of the mean (95% confidence, Student's t); `±n/a` for a single sample",
    `- vs = ${BASE.name} ops/s / the ops/s of the library (> 1: ${BASE.name} is faster)`,
    `- ${NATIVE.name} vs panva/jose = ${NATIVE.name} ops/s / panva/jose ops/s (> 1: ${NATIVE.name} is faster)`,
    `- \`${NONE}\`: the library does not implement the algorithm or the operation, or the runtime does not implement what it delegates to`,
    "",
    "## Suites",
    "",
    `| Suite | ${LIBS.map((lib) => `${lib.name} package`).join(" | ")} |`,
    `| --- | ${LIBS.map(() => "---").join(" | ")} |`,
  ];
  const seen = new Set<string>();
  for (const r of results) {
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    lines.push(
      `| ${r.label} | ${
        LIBS.map((lib) => pkgs(r.packages[lib.id])).join(" | ")
      } |`,
    );
  }
  for (const op of opList) {
    const rows = results.filter((r) => r.op === op);
    if (rows.length === 0) continue;
    const { libs, others } = columns(op);
    const compared = pairs(libs);
    const vs = [
      ...others.map((lib) => `vs ${lib.name}`),
      ...compared.map(([a, b]) => `${a.name} vs ${b.name}`),
    ];
    lines.push(
      "",
      `## ${op}`,
      "",
      `${OP_DESCRIPTIONS[op]}.`,
      "",
      `| Suite | ${
        libs.map((lib) => `${lib.name} ops/s | ${lib.name} mean`).join(" | ")
      } | ${vs.join(" | ")} |`,
      `| --- | ${libs.map(() => "---: | ---:").join(" | ")} | ${
        vs.map(() => "---:").join(" | ")
      } |`,
    );
    for (const r of rows) {
      const cells = libs.map((lib) => {
        const s = r.stats[lib.id];
        return s === undefined
          ? `${NONE} | ${NONE}`
          : `${ops(s.hz)} ${pct(s.rme)} | ${time(s.mean)}`;
      });
      const ratios = [
        ...others.map((lib) => ratio(r, lib.id)),
        ...compared.map(([a, b]) => ratio(r, b.id, a.id)),
      ];
      lines.push(
        `| ${r.label} | ${cells.join(" | ")} | ${ratios.join(" | ")} |`,
      );
    }
  }
  lines.push("");
  return lines.join("\n");
}
