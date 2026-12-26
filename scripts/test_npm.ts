/**
 * Tests the npm packages as an application gets them: each is packed as it is
 * published (`npm pack`) and installed from the archive, in a project of its
 * own. There every path which the packages export is imported by the names of
 * the packages, from a module which Node.js runs, and which TypeScript checks
 * for the types of each. The other tests import the built files by their
 * paths, which does not go through "exports" in the package.json of a
 * package.
 *
 * What is expected is taken from the sources: the name and the version of a
 * package, and the paths which it exports on JSR ("exports" in its
 * deno.json), which the npm package has to export as well, each with the
 * file built from the same module. The paths in "exports" of the package.json
 * of the npm package are imported too.
 *
 * It is run by Node.js (>= 22.18), which runs TypeScript directly: only the
 * syntax which can be erased is used. npm is taken from PATH, and TypeScript
 * is the one of npm/package.json: the npm packages have to be built first
 * (`deno task dnt`), and the tools installed (`npm ci` in npm/).
 *
 * Usage (from anywhere in the repository):
 *   deno task test:npm
 */

import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

/** The packages of the repository (packages/<name>) which are built for npm. */
const SOURCES = [
  "mlkem",
  "mldsa",
  "hqc",
  "slhdsa",
  "fndsa",
  "jose",
  "cose",
  "hybridkem",
  "paseto",
];

/** The ones which are built under the name without the scope as well. */
const UNSCOPED = ["mlkem"];

/** An npm package, as the sources say it has to be. */
interface Expected {
  name: string;
  version: string;
  /** The directory under npm/ which it is built in. */
  dir: string;
  /**
   * The paths which it exports on JSR, each with the file of the npm package
   * which is built from the same module: "./jwk" with "esm/jwk.js".
   */
  exports: Map<string, string>;
}

/** What the module written to the project exports: see below. */
interface Imports {
  modules: Record<string, Record<string, unknown>>;
  manifests: Record<string, { name?: string; version?: string }>;
  resolved: Record<string, string>;
}

// deno-lint-ignore no-explicit-any
function readJson(path: string): any {
  return JSON.parse(readFileSync(path, "utf8"));
}

const expected: Expected[] = SOURCES.flatMap((source) => {
  const deno = readJson(join(ROOT, "packages", source, "deno.json"));
  // "exports" of a deno.json is a path if the package exports one module.
  const paths: Record<string, string> = typeof deno.exports === "string"
    ? { ".": deno.exports }
    : deno.exports;
  const exports = new Map(
    Object.entries(paths).map((
      [subpath, path],
    ) => [subpath, path.replace(/^\.\//, "esm/").replace(/\.ts$/, ".js")]),
  );
  return [deno.name, ...(UNSCOPED.includes(source) ? [source] : [])].map(
    (name: string) => ({
      name,
      version: deno.version,
      // "webpqc-mlkem" for "@webpqc/mlkem"
      dir: name.replace(/^@/, "").replace("/", "-"),
      exports,
    }),
  );
});

// The real path: the modules are resolved to theirs.
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "webpqc-test-npm-")));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));

// A signal ends the command which is running, and then the test: it would
// end the process without the above, and leave the command running.
let running: ChildProcess | undefined;
let interrupted: number | undefined;
for (
  const [signal, code] of [
    ["SIGINT", 130],
    ["SIGTERM", 143],
    ["SIGHUP", 129],
  ] as const
) {
  process.on(signal, () => {
    interrupted = code;
    if (running === undefined) {
      process.exit(code);
    }
    running.kill(signal);
  });
}

/** Runs a command to its end, and fails if it does. */
function run(
  command: string,
  args: string[],
  cwd: string,
  stdout: "inherit" | "ignore" = "inherit",
): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd,
      stdio: ["ignore", stdout, "inherit"],
    });
    running = child;
    const ended = (error?: Error) => {
      running = undefined;
      if (interrupted !== undefined) {
        process.exit(interrupted);
      }
      if (error) reject(error);
      else resolve();
    };
    child.on("error", ended);
    child.on("close", (code, signal) => {
      ended(
        code === 0
          ? undefined
          : new Error(`${command} ${args[0]}: ${signal ?? `exit ${code}`}`),
      );
    });
  });
}

const archives = join(tmp, "archives");
const project = join(tmp, "project");
mkdirSync(archives);
mkdirSync(project);

for (const { dir } of expected) {
  await run(
    "npm",
    ["pack", "--silent", "--pack-destination", archives],
    join(ROOT, "npm", dir),
    // the name of the archive
    "ignore",
  );
}

// ESM, as the packages are, and as the module which imports them.
writeFileSync(
  join(project, "package.json"),
  JSON.stringify(
    { name: "webpqc-test-npm", private: true, type: "module" },
    null,
    2,
  ) + "\n",
);
// Nothing is taken from the registry: the packages depend on no other.
await run(
  "npm",
  [
    "install",
    "--silent",
    "--offline",
    "--no-audit",
    "--no-fund",
    ...readdirSync(archives).map((file) => join(archives, file)),
  ],
  project,
);

// The packages which are installed are the ones which the sources name, in
// the versions of the sources: neither another name, nor an earlier build.
const installed: Record<string, string> =
  readJson(join(project, "package.json")).dependencies ?? {};
const names = (list: string[]) => [...list].sort().join(", ");
if (names(Object.keys(installed)) !== names(expected.map(({ name }) => name))) {
  throw new Error(
    `The packages installed are ${names(Object.keys(installed))}: expected ${
      names(expected.map(({ name }) => name))
    }`,
  );
}

// What is imported: the modules, each with the file which it has to be found
// in if the sources say, and the package.json of each package.
const modules = new Map<string, { pkg: Expected; file?: string }>();
const manifests = new Map<string, Expected>();
for (const pkg of expected) {
  const { name } = pkg;
  const built = readJson(join(project, "node_modules", name, "package.json"));
  if (built.version !== pkg.version) {
    throw new Error(
      `${name}: ${built.version} is built, and the sources are ${pkg.version}`,
    );
  }
  const subpaths = new Set<string>([
    ...pkg.exports.keys(),
    ...Object.keys(built.exports ?? {}),
  ]);
  subpaths.delete("./package.json");
  for (const subpath of subpaths) {
    // "." is the package itself, and "./jwk" is "<name>/jwk".
    modules.set(name + subpath.slice(1), {
      pkg,
      file: pkg.exports.get(subpath),
    });
  }
  manifests.set(`${name}/package.json`, pkg);
}

// The module which imports them, in the project: a package is looked for
// from the directory of the module which imports it. It is TypeScript, which
// Node.js runs and TypeScript checks: every module is used, so that its types
// have to be resolved, as without them the import is an error where implicit
// `any` is one ("strict").
const entries = (
  specifiers: string[],
  value: (specifier: string, i: number) => string,
) =>
  specifiers.map((specifier, i) =>
    `  ${JSON.stringify(specifier)}: ${value(specifier, i)},\n`
  ).join("");
const moduleNames = [...modules.keys()];
const manifestNames = [...manifests.keys()];
writeFileSync(
  join(project, "imports.ts"),
  moduleNames.map((specifier, i) =>
    `import * as m${i} from ${JSON.stringify(specifier)};\n`
  ).join("") +
    manifestNames.map((specifier, i) =>
      `import p${i} from ${JSON.stringify(specifier)} with { type: "json" };\n`
    ).join("") +
    `export const modules = {\n${entries(moduleNames, (_, i) => `m${i}`)}};\n` +
    `export const manifests = {\n${
      entries(manifestNames, (_, i) => `p${i}`)
    }};\n` +
    // Where each is found.
    `export const resolved = {\n${
      entries(
        [...moduleNames, ...manifestNames],
        (specifier) => `import.meta.resolve(${JSON.stringify(specifier)})`,
      )
    }};\n`,
);

const imported: Imports = await import(
  pathToFileURL(join(project, "imports.ts")).href
);
const nodeModules = pathToFileURL(join(project, "node_modules")).href + "/";
/** The file of a package which a specifier is resolved to. */
function fileOf(specifier: string, name: string): string {
  const resolved = imported.resolved[specifier];
  // Not one which is found elsewhere, e.g. linked globally.
  if (!resolved.startsWith(`${nodeModules}${name}/`)) {
    throw new Error(`${specifier}: resolved to ${resolved}`);
  }
  return resolved.slice(`${nodeModules}${name}/`.length);
}
for (const [specifier, { pkg, file }] of modules) {
  const resolved = fileOf(specifier, pkg.name);
  // Not the file of another module of the package.
  if (file !== undefined && resolved !== file) {
    throw new Error(`${specifier}: is ${resolved}, and has to be ${file}`);
  }
  if (Object.keys(imported.modules[specifier]).length === 0) {
    throw new Error(`${specifier}: exports nothing`);
  }
  console.log(`${specifier}: ok`);
}
for (const [specifier, pkg] of manifests) {
  fileOf(specifier, pkg.name);
  const manifest = imported.manifests[specifier];
  if (manifest.name !== pkg.name || manifest.version !== pkg.version) {
    throw new Error(`${specifier}: not the package.json of ${pkg.name}`);
  }
  console.log(`${specifier}: ok`);
}

// What an application which is ESM on Node.js has: "nodenext" resolves the
// types through "exports", as Node.js resolves the modules. The declarations
// of the packages are checked too ("skipLibCheck" is not set), with the
// libraries which they are built with.
writeFileSync(
  join(project, "tsconfig.json"),
  JSON.stringify(
    {
      compilerOptions: {
        strict: true,
        noEmit: true,
        target: "es2022",
        lib: ["es2022", "dom"],
        module: "nodenext",
        resolveJsonModule: true,
        types: [],
      },
      files: ["imports.ts"],
    },
    null,
    2,
  ) + "\n",
);
try {
  await run(
    process.execPath,
    [join(ROOT, "npm/node_modules/typescript/bin/tsc"), "-p", project],
    project,
  );
} catch {
  // What TypeScript has printed says why.
  console.error("types: failed");
  process.exit(1);
}
console.log("types: ok");
