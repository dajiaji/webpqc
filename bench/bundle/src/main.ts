/**
 * Bundle size benchmark for `@webpqc/mlkem`, `@webpqc/mldsa`, `@webpqc/hqc`,
 * `@webpqc/slhdsa`, `@webpqc/fndsa` and `@webpqc/jose`.
 *
 * For each parameter set, bundles a minimal "typical" application per
 * operation (key generation, encap / decap, sign / verify) with real-world
 * bundlers (esbuild, rollup + terser) and reports the minified / gzip /
 * brotli sizes. `@webpqc/*` is measured in the two variants which an
 * application chooses between: with the TypeScript fallback of the
 * operation, and native-only, without it, for the algorithms which the Web
 * Cryptography API has. `@noble/post-quantum` and `@oqs/liboqs-js` (liboqs compiled
 * to WebAssembly, whose bundles include the WebAssembly binary) are measured
 * the same way for comparison, for the algorithms which they implement.
 * `sideEffects: false` is honored for every package.
 *
 * `@webpqc/jose` is measured with applications which sign and verify JWSs and
 * JWTs of ML-DSA, and handle JWKs, and is compared with `jose` (panva/jose).
 */

import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join, relative, resolve } from "node:path";
import { parseArgs } from "node:util";

import { BUNDLERS } from "./bundlers/index.ts";
import type { BundlerId } from "./bundlers/index.ts";
import { JOSE_LIBS } from "./joseLibs.ts";
import { verifyJose } from "./joseVerify.ts";
import { libsOf, ROLES } from "./libs.ts";
import type { LibId, Role } from "./libs.ts";
import { measure } from "./measure.ts";
import { DIST, REPO_ROOT, TOOL_ROOT } from "./paths.ts";
import { printModules, printTable, toMarkdown } from "./report.ts";
import type { ByLib, LibResult, Meta, Result } from "./report.ts";
import { JOSE_ROLES, JOSE_SUITES, SUITES } from "./suites.ts";
import type { JoseRole, JoseSuite, Suite } from "./suites.ts";
import { verify } from "./verify.ts";
import type { BundleFiles } from "./verify.ts";

const USAGE = `Usage: node src/main.ts [options]

Options:
  --filter <substr>   Only run suites whose id contains <substr>
  --bundler <id>      Only use the given bundler (esbuild | rollup); repeatable
  --analyze           Print the per-module size breakdown (esbuild only)
  --json <path>       Write the results as JSON
  --md <path>         Write the results as Markdown tables
  --keep              Keep the generated bundles under ./dist/run-*
  --no-verify         Skip the runtime check of the bundles
  -h, --help          Show this help
`;

function gitRevision(): string {
  try {
    const git = (...args: string[]) =>
      execFileSync("git", args, { cwd: REPO_ROOT }).toString().trim();
    const rev = git("rev-parse", "--short", "HEAD");
    // The measured sources, the script which says what `sideEffects` their
    // npm packages declare (see sources.ts) and this tool (incl. its
    // lockfile) all affect the results.
    const dirty = git(
      "status",
      "--porcelain",
      "--",
      "packages",
      "scripts/build_npm.ts",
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

/** An application of a library for each of the roles which it has one for. */
interface Apps {
  readonly id: LibId;
  readonly packages: string[];
  readonly roles: readonly (Role | JoseRole)[];
  /** Whether its bundles run on this runtime, and so are verified. */
  readonly verified: boolean;
  /** Generates the ESM source of the application entry point. */
  entry(role: Role | JoseRole): string;
}

/** What is bundled for a suite, and how the bundles are verified. */
interface Plan {
  readonly roles: readonly (Role | JoseRole)[];
  /** `@webpqc` first. */
  readonly apps: Apps[];
  verify(files: BundleFiles): Promise<void>;
}

function planOf(suite: Suite | JoseSuite): Plan {
  if (suite.kind === "jose") {
    return {
      roles: JOSE_ROLES,
      apps: JOSE_LIBS.map((lib) => ({
        id: lib.id,
        packages: lib.packages(suite),
        roles: lib.roles,
        verified: true,
        entry: (role) => lib.entry(suite, role as JoseRole),
      })),
      verify: (files) => verifyJose(suite, files),
    };
  }
  const roles: readonly Role[] = ROLES[suite.kind];
  return {
    roles,
    apps: libsOf(suite).map((lib) => ({
      id: lib.id,
      packages: lib.packages(suite),
      roles,
      verified: lib.verifies?.(suite) ?? true,
      entry: (role) => lib.entry(suite, role as Role),
    })),
    verify: (files) => verify(suite, files),
  };
}

async function packageVersion(name: string): Promise<string> {
  const path = join(TOOL_ROOT, "node_modules", name, "package.json");
  const pkg = JSON.parse(await readFile(path, "utf8")) as { version: string };
  return pkg.version;
}

async function main(): Promise<void> {
  const { values: opts } = parseArgs({
    options: {
      filter: { type: "string", default: "" },
      bundler: { type: "string", multiple: true },
      analyze: { type: "boolean", default: false },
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

  const suites = [...SUITES, ...JOSE_SUITES].filter((s) =>
    s.id.includes(opts.filter)
  );
  if (suites.length === 0) {
    throw new Error(`No suite matches --filter ${opts.filter}`);
  }
  syncSha3();
  const bundlers = opts.bundler === undefined
    ? BUNDLERS
    : opts.bundler.map((id) => {
      const b = BUNDLERS.find((b) => b.id === id);
      if (b === undefined) throw new Error(`Unknown bundler: ${id}`);
      return b;
    });

  // Bundles are always written to disk (they are imported for verification),
  // into a directory of this run only: another run may be using ./dist at
  // the same time. It is removed afterwards unless --keep is given.
  await mkdir(DIST, { recursive: true });
  const outDir = await mkdtemp(join(DIST, "run-"));

  const results: Result[] = [];
  try {
    for (const suite of suites) {
      const plan = planOf(suite);
      const { roles, apps } = plan;
      const packages = Object.fromEntries(
        apps.map((app) => [app.id, app.packages]),
      ) as ByLib<string[]>;
      const unverified = opts.verify
        ? apps.filter((app) => !app.verified).map((app) => app.id)
        : [];
      const byRole = Object.fromEntries(
        roles.map((role) => [role, {}]),
      ) as Record<Role | JoseRole, Result["sizes"]>;

      for (const bundler of bundlers) {
        const files: BundleFiles = {};
        for (const role of roles) {
          byRole[role][bundler.id] = {} as ByLib<LibResult>;
        }
        for (const lib of apps) {
          const libFiles: Partial<Record<Role | JoseRole, string>> = {};
          files[lib.id] = libFiles;
          for (const role of lib.roles) {
            const { code, modules } = await bundler.bundle(lib.entry(role));
            const file = join(
              outDir,
              bundler.id,
              `${suite.id}.${lib.id.replace(/[@/]/g, "")}.${role}.mjs`,
            );
            await mkdir(join(outDir, bundler.id), { recursive: true });
            await writeFile(file, code);
            libFiles[role] = file;
            byRole[role][bundler.id]![lib.id] = { ...measure(code), modules };
            if (opts.analyze && modules !== undefined) {
              printModules(
                `${suite.id} / ${bundler.id} / ${lib.id} / ${role}`,
                modules,
              );
            }
          }
        }
        if (opts.verify) {
          await plan.verify(files);
        }
        process.stderr.write(
          `  ${opts.verify ? "✔" : "-"} ${suite.id} (${bundler.id})\n`,
        );
      }

      for (const role of roles) {
        results.push({
          id: suite.id,
          label: suite.label,
          kind: suite.kind,
          role,
          packages,
          ...(unverified.length > 0 ? { unverified } : {}),
          sizes: byRole[role],
        });
      }
    }
  } finally {
    if (opts.keep) {
      process.stderr.write(
        `  bundles kept in ${relative(TOOL_ROOT, outDir)}\n`,
      );
    } else {
      // Only the directory of this run: ./dist itself stays, as another run
      // may be about to create its directory in it.
      await rm(outDir, { recursive: true, force: true });
    }
  }

  const bundlerIds: BundlerId[] = bundlers.map((b) => b.id);
  const meta: Meta = {
    measuredAt: new Date().toISOString(),
    revision: gitRevision(),
    verified: opts.verify,
    bundlers: Object.fromEntries(bundlers.map((b) => [b.id, b.description])),
    nobleVersion: await packageVersion("@noble/post-quantum"),
    liboqsVersion: await packageVersion("@oqs/liboqs-js"),
    panvaVersion: await packageVersion("jose"),
    node: process.version,
  };

  printTable(results, bundlerIds);

  if (opts.json !== undefined) {
    await writeFile(
      resolve(opts.json),
      JSON.stringify({ meta, results }, null, 2) + "\n",
    );
  }
  if (opts.md !== undefined) {
    await writeFile(
      resolve(opts.md),
      toMarkdown(results, meta, bundlerIds),
    );
  }
}

await main();
