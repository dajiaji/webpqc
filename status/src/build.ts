/**
 * Builds what the runtimes run, with esbuild.
 *
 * The probe is written in TypeScript, and most of the runtimes which it
 * probes do not run TypeScript, so it is bundled into JavaScript modules.
 * `@webpqc/*` packages are bundled directly from `packages/<name>/mod.ts`, so
 * that the page always reflects the current working tree.
 */

import * as esbuild from "esbuild";
import { execFileSync } from "node:child_process";
import { cp, mkdir, readFile, rm } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";

import { DIST, PUBLIC, REPO_ROOT, SITE, TOOL_ROOT } from "./paths.ts";
import type { Source } from "./probe.ts";

const PACKAGES_DIR = join(REPO_ROOT, "packages");
const SRC = join(TOOL_ROOT, "src");

function webpqcPackageOf(path: string): string | undefined {
  const rel = relative(PACKAGES_DIR, path);
  if (rel.startsWith("..") || rel === "") return undefined;
  return rel.split(sep)[0];
}

/**
 * The packages which the probe runs (runner.ts), in the order in which the
 * page lists them. The build fails if a bundle has another one.
 */
const PROBED_PACKAGES: readonly string[] = [
  "mlkem",
  "mldsa",
  "slhdsa",
  "hybridkem",
  "fndsa",
  "hqc",
];

/**
 * The revision of the repository. Both the packages and this tool are in the
 * bundles of the probe.
 */
function gitRevision(): string {
  try {
    const git = (...args: string[]) =>
      execFileSync("git", args, {
        cwd: REPO_ROOT,
        stdio: ["ignore", "pipe", "ignore"],
      }).toString().trim();
    const rev = git("rev-parse", "--short", "HEAD");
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

/** The sources of `@webpqc/*` which the bundles of the probe are built from. */
async function webpqcSource(): Promise<Source> {
  const packages: Record<string, string> = {};
  for (const name of PROBED_PACKAGES) {
    const path = join(PACKAGES_DIR, name, "deno.json");
    const { version } = JSON.parse(await readFile(path, "utf8")) as {
      version?: unknown;
    };
    if (typeof version !== "string") {
      throw new Error(`${path} has no version.`);
    }
    packages[name] = version;
  }
  return { revision: gitRevision(), packages };
}

/** Resolves `@webpqc/<name>` to `packages/<name>/mod.ts`. */
const webpqcSources: esbuild.Plugin = {
  name: "webpqc-sources",
  setup(build) {
    build.onResolve({ filter: /^@webpqc\/([a-z0-9-]+)$/ }, (args) => {
      const name = args.path.slice("@webpqc/".length);
      if (!PROBED_PACKAGES.includes(name)) {
        // Its version would not be in the results.
        return {
          errors: [{ text: `${args.path} is not in PROBED_PACKAGES.` }],
        };
      }
      return { path: join(PACKAGES_DIR, name, "mod.ts") };
    });
    // Relative imports inside packages/<name>/
    build.onResolve({ filter: /^\.\.?\// }, (args) => {
      if (webpqcPackageOf(args.importer) === undefined) return undefined;
      return { path: resolve(dirname(args.importer), args.path) };
    });
  },
};

/**
 * The page and its worker import the probe which the browsers are probed
 * with.
 */
const sharedProbe: esbuild.Plugin = {
  name: "shared-probe",
  setup(build) {
    build.onResolve({ filter: /^\.\/runner\.ts$/ }, () => ({
      path: "./probe.js",
      external: true,
    }));
  },
};

async function bundle(
  entry: string,
  outfile: string,
  source: Source,
  plugins: esbuild.Plugin[] = [],
): Promise<void> {
  await esbuild.build({
    entryPoints: [join(SRC, entry)],
    outfile,
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2022",
    minify: true,
    legalComments: "none",
    logLevel: "silent",
    // What the probe records in its results.
    define: { __WEBPQC_SOURCE__: JSON.stringify(source) },
    plugins: [...plugins, webpqcSources],
  });
}

/**
 * The bundles which the command-line runtimes, workerd and Fastly Compute
 * run. The one of Fastly Compute is compiled to WebAssembly when it is
 * probed.
 */
export const CLI: string = join(DIST, "cli.js");
export const WORKER = "worker.js";
export const FASTLY: string = join(DIST, "fastly.js");

/**
 * Builds the bundles in {@link DIST}, and the page in {@link SITE}. If it
 * fails, what it has built is left in {@link DIST}, for the caller to remove.
 */
export async function build(): Promise<void> {
  await rm(DIST, { recursive: true, force: true });
  await mkdir(SITE, { recursive: true });
  const source = await webpqcSource();
  // All of them are waited for, also after one of them fails, so that none
  // of them writes to DIST after the caller has removed it.
  const outcomes = await Promise.allSettled([
    bundle("cli.ts", CLI, source),
    bundle("worker.ts", join(DIST, WORKER), source),
    bundle("fastly.ts", FASTLY, source),
    // What the browsers run: the probe, and the page which imports it.
    bundle("runner.ts", join(SITE, "probe.js"), source),
    bundle("page.ts", join(SITE, "page.js"), source, [sharedProbe]),
    bundle(
      "probe-worker.ts",
      join(SITE, "probe-worker.js"),
      source,
      [sharedProbe],
    ),
    cp(PUBLIC, SITE, { recursive: true }),
  ]);
  for (const outcome of outcomes) {
    if (outcome.status === "rejected") throw outcome.reason;
  }
}
