/**
 * Performance benchmark for `@webpqc/mlkem`, `@webpqc/hybridkem`,
 * `@webpqc/mldsa`, `@webpqc/hqc`, `@webpqc/slhdsa`, `@webpqc/fndsa` and
 * `@webpqc/jose`.
 *
 * For each parameter set (the same set as bench/bundle), an adapter for
 * `@webpqc/*` (repository sources), for `@noble/post-quantum` and for
 * `@oqs/liboqs-js` (liboqs compiled to WebAssembly) is bundled with esbuild
 * for the algorithms which the library implements, and loaded into the
 * runtime which is measured: Node.js, which runs this tool, Deno, Bun or
 * Chrome.
 * There the adapters are checked for interoperability, then key generation,
 * encap / decap and sign / verify are timed (measure.ts).
 *
 * `@webpqc/jose` is measured with the signers and the verifiers of
 * `@webpqc/mldsa`, and compared with `jose` (panva/jose): signing and
 * verifying JWSs and JWTs, and the JWK Thumbprint.
 *
 * ECDSA, Ed25519, ECDH and X25519 are timed as well, in the Web Cryptography
 * API of the runtime alone: the traditional algorithms, which the
 * post-quantum ones can then be compared with.
 *
 * With `--by-message`, the two variants of `@webpqc/*` are compared with
 * each other instead, by the length of the message: which of the Web
 * Cryptography API and the TypeScript implementation is faster depends on it.
 */

import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { availableParallelism, cpus, release, totalmem } from "node:os";
import { join, relative, resolve } from "node:path";
import { parseArgs } from "node:util";

import { BUILD_DESCRIPTION, bundle } from "./build.ts";
import { libsOf, traditionalEntry, WEB_CRYPTO } from "./libs.ts";
import type { LibId } from "./libs.ts";
import { cpuFeatures, osName } from "./machine.ts";
import type { LibPlan, Plan } from "./measure.ts";
import { DIST, REPO_ROOT, TOOL_ROOT } from "./paths.ts";
import { printTable, toMarkdown } from "./report.ts";
import type { Meta, Runner } from "./report.ts";
import { runIn, RUNTIMES } from "./runtimes.ts";
import type { Run, RuntimeId } from "./runtimes.ts";
import {
  MESSAGE_LENGTHS,
  MESSAGE_OPS,
  MESSAGE_SUITES,
  messageOps,
  OPS,
  SUITES,
  TRADITIONAL_SUITES,
} from "./suites.ts";
import type { Op } from "./suites.ts";

/** The two variants of `@webpqc/*`, which `--by-message` compares. */
const VARIANTS: readonly LibId[] = ["@webpqc", "@webpqc/native"];

const USAGE = `Usage: node src/main.ts [options]

Options:
  --runtime <id>      The runtime to measure in (default: node):
                      node, the Node.js which runs this tool; deno, the Deno
                      in PATH; bun, the Bun in PATH; or chrome, the stable
                      Chrome which is installed, through Playwright
  --filter <substr>   Only run suites whose id contains <substr>; those of
                      the traditional algorithms are ecdsap256, ed25519,
                      ecdhp256 and x25519
  --op <op>           Only run the given operation; repeatable
                      (${OPS.join(" | ")})
  --time <ms>         Measurement time per library and operation (default: 1000)
  --warmup <ms>       Warm-up time per library and operation (default: 300)
  --rounds <n>        Split the measurement into <n> rounds, alternating the
                      library order between rounds (default: 4)
  --message <bytes>   Length of the message which is signed (default: 64)
  --by-message        Compare the two variants of @webpqc/* by the length of
                      the message, instead of the libraries: signing and
                      verification of ML-DSA and SLH-DSA, native-only and with
                      the TypeScript fallback, with each length. --message is
                      then repeatable (default:
                      ${MESSAGE_LENGTHS.join(", ")}).
                      A suite which the runtime does not have natively is
                      left out, as there is nothing to compare, and so is
                      signing with the SLH-DSA "s" parameter sets, which
                      takes seconds with any message
  --json <path>       Write the results as JSON
  --md <path>         Write the results as Markdown tables
  --keep              Keep the generated bundles under ./dist/run-*
  --no-verify         Skip the interoperability check of the libraries
  -h, --help          Show this help
`;

/**
 * The runner of GitHub Actions which runs the benchmark, from the variables
 * which it sets: undefined elsewhere. The numbers depend on it.
 */
function githubRunner(): Runner | undefined {
  const env = process.env;
  if (env.GITHUB_ACTIONS !== "true") return undefined;
  const image = [env.ImageOS, env.ImageVersion].filter(Boolean).join(" ");
  return {
    environment: env.RUNNER_ENVIRONMENT ?? "unknown",
    ...(image === "" ? {} : { image }),
    url:
      `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`,
  };
}

function gitRevision(): string {
  try {
    const git = (...args: string[]) =>
      execFileSync("git", args, { cwd: REPO_ROOT }).toString().trim();
    const rev = git("rev-parse", "--short", "HEAD");
    // Both the measured sources and this tool (incl. its lockfile) affect
    // the results.
    const dirty = git(
      "status",
      "--porcelain",
      "--",
      "packages",
      relative(REPO_ROOT, TOOL_ROOT),
    ).length > 0;
    return dirty ? `${rev}-dirty` : rev;
  } catch {
    return "unknown";
  }
}

/**
 * Updates the copies of packages/sha3 in the packages, which are not tracked
 * by Git, so that the bundles are built from the current working tree.
 */
function syncSha3(): void {
  try {
    execFileSync(
      "deno",
      [
        "run",
        "--allow-read",
        "--allow-write",
        join(REPO_ROOT, "scripts", "sync_sha3.ts"),
      ],
      { stdio: ["ignore", "inherit", "inherit"] },
    );
  } catch (e: unknown) {
    throw new Error(
      "Failed to update the copies of packages/sha3 with Deno, which this " +
        "repository requires (scripts/sync_sha3.ts)",
      { cause: e },
    );
  }
}

async function packageVersion(name: string): Promise<string> {
  const path = join(TOOL_ROOT, "node_modules", name, "package.json");
  const pkg = JSON.parse(await readFile(path, "utf8")) as { version: string };
  return pkg.version;
}

function integer(name: string, value: string, min: number): number {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min) {
    throw new Error(`--${name} must be an integer >= ${min}: ${value}`);
  }
  return n;
}

async function main(): Promise<void> {
  const { values: opts } = parseArgs({
    options: {
      runtime: { type: "string", default: "node" },
      filter: { type: "string", default: "" },
      op: { type: "string", multiple: true },
      time: { type: "string", default: "1000" },
      warmup: { type: "string", default: "300" },
      rounds: { type: "string", default: "4" },
      message: { type: "string", multiple: true },
      "by-message": { type: "boolean", default: false },
      json: { type: "string" },
      md: { type: "string" },
      keep: { type: "boolean", default: false },
      verify: { type: "boolean", default: true },
      help: { type: "boolean", short: "h", default: false },
    },
    allowNegative: true,
    strict: true,
  });
  if (opts.help) {
    process.stdout.write(USAGE);
    return;
  }

  if (!(RUNTIMES as readonly string[]).includes(opts.runtime)) {
    throw new Error(`Unknown runtime: ${opts.runtime}`);
  }
  const runtime = opts.runtime as RuntimeId;
  const byMessage = opts["by-message"];
  const suites = (byMessage ? MESSAGE_SUITES : SUITES).filter((s) =>
    s.id.includes(opts.filter)
  );
  // The traditional algorithms sign a message as well, but have no variants
  // to compare by its length.
  const traditional = byMessage
    ? []
    : TRADITIONAL_SUITES.filter((s) => s.id.includes(opts.filter));
  if (suites.length === 0 && traditional.length === 0) {
    throw new Error(`No suite matches --filter ${opts.filter}`);
  }
  const allOps: readonly Op[] = byMessage ? MESSAGE_OPS : OPS;
  const opList: readonly Op[] = opts.op === undefined
    ? allOps
    : [...new Set(opts.op)].map((op) => {
      if (!(allOps as readonly string[]).includes(op)) {
        throw new Error(
          byMessage && (OPS as readonly string[]).includes(op)
            ? `Not an operation of --by-message: ${op}`
            : `Unknown operation: ${op}`,
        );
      }
      return op as Op;
    });
  const time = integer("time", opts.time, 1);
  const warmupMs = integer("warmup", opts.warmup, 0);
  const rounds = integer("rounds", opts.rounds, 1);
  const messages = opts.message === undefined
    ? (byMessage ? [...MESSAGE_LENGTHS] : [64])
    : [...new Set(opts.message.map((v) => integer("message", v, 0)))];
  if (!byMessage && messages.length > 1) {
    throw new Error("--message is repeatable only with --by-message");
  }
  syncSha3();

  // The bundles are written to a directory of this run only: another run
  // may be using ./dist at the same time. It is removed afterwards unless
  // --keep is given.
  await mkdir(DIST, { recursive: true });
  const outDir = await mkdtemp(join(DIST, "run-"));

  let run: Run;
  try {
    const plan: Plan = {
      suites: [],
      time,
      warmup: warmupMs,
      rounds,
      messages,
      byMessage,
      verify: opts.verify,
    };
    for (const suite of suites) {
      const suiteOps = byMessage ? messageOps(suite) : suite.ops;
      const ops = opList.filter((op) => suiteOps.includes(op));
      if (ops.length === 0) continue;
      const libs: LibPlan[] = [];
      for (const lib of libsOf(suite)) {
        if (byMessage && !VARIANTS.includes(lib.id)) continue;
        const file = `${suite.id}.${lib.id.replace(/[@/]/g, "")}.mjs`;
        await writeFile(join(outDir, file), await bundle(lib.entry(suite)));
        libs.push({
          id: lib.id,
          name: lib.name,
          url: `./${file}`,
          measures: suite.ops.filter((op) => lib.measures?.(op) ?? true),
          packages: lib.packages(suite),
        });
      }
      plan.suites.push({
        id: suite.id,
        label: suite.label,
        kind: suite.kind,
        ops,
        libs,
      });
    }
    for (const suite of traditional) {
      const ops = opList.filter((op) => suite.ops.includes(op));
      if (ops.length === 0) continue;
      const file = `${suite.id}.${WEB_CRYPTO.id}.mjs`;
      await writeFile(join(outDir, file), await bundle(traditionalEntry(suite)));
      plan.suites.push({
        id: suite.id,
        label: suite.label,
        kind: suite.kind,
        ops,
        libs: [{
          ...WEB_CRYPTO,
          url: `./${file}`,
          measures: [...suite.ops],
          packages: [],
        }],
      });
    }
    process.stderr.write(`Running in ${runtime}\n`);
    run = await runIn(runtime, plan, outDir);
  } finally {
    if (!opts.keep) {
      await rm(outDir, { recursive: true, force: true });
    } else {
      process.stderr.write(`Bundles are kept in ${outDir}\n`);
    }
  }
  const { results } = run;
  process.stderr.write(
    `Measured in ${run.runtime.name} ${run.runtime.version}\n`,
  );
  if (results.length === 0) {
    throw new Error("No operation to run for the selected suites");
  }

  const meta: Meta = {
    measuredAt: new Date().toISOString(),
    revision: gitRevision(),
    build: BUILD_DESCRIPTION,
    nobleVersion: await packageVersion("@noble/post-quantum"),
    liboqsVersion: await packageVersion("@oqs/liboqs-js"),
    panvaVersion: await packageVersion("jose"),
    runtime: run.runtime,
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    os: osName(),
    kernel: release(),
    cpu: cpus()[0]?.model.trim() ?? "unknown",
    cpuFeatures: cpuFeatures(),
    cores: availableParallelism(),
    memory: totalmem(),
    runner: githubRunner(),
    time,
    warmup: warmupMs,
    rounds,
    message: messages[0],
    ...(byMessage ? { messages } : {}),
  };

  const ranOps = opList.filter((op) => results.some((r) => r.op === op));
  printTable(results, ranOps);

  if (opts.json !== undefined) {
    await writeFile(
      resolve(opts.json),
      JSON.stringify({ meta, results }, null, 2) + "\n",
    );
  }
  if (opts.md !== undefined) {
    await writeFile(resolve(opts.md), toMarkdown(results, meta, ranOps));
  }
}

await main();
