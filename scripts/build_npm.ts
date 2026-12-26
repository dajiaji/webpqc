/**
 * Builds the npm package of a package of this repository with dnt, and makes
 * the copy of its runtime tests under npm/test/.
 *
 * The dnt.ts of each package calls buildNpmPackage() with what is its own:
 * the description, the keywords and the like. What the npm packages have in
 * common is here.
 *
 * The paths are relative to the directory of the package, where its dnt.ts is
 * run (`deno task dnt:<name>`).
 */

import { build, emptyDir } from "@deno/dnt";
import { copySync, ensureDirSync } from "@std/fs";

const NPM_DIR = "../../npm";

// What the tools of the runtime tests write next to the tests. It is left as
// it is: the build neither removes nor copies it.
const WRITTEN_BY_TOOLS = [
  "node_modules",
  ".wrangler",
  "test-results",
  "playwright-report",
];

/** The runtime tests of a package, which are copied under npm/test/. */
export interface RuntimeTests {
  /**
   * What is copied of test/runtimes/, to npm/test/<directory>/runtimes/: the
   * names of its directories, or "." for all of it. By default the tests for
   * the browsers and Cloudflare Workers.
   */
  directories?: string[];
  /**
   * The names of the files which are generated next to the tests, such as the
   * bundles of the npm packages. They are not copied.
   */
  generated?: string[];
  /**
   * Whether the package built here is placed in the copy of the Cloudflare
   * Workers test, in src/<name without the scope>/. By default it is.
   */
  builtPackage?: boolean;
}

/** What is its own of the npm package of a package of this repository. */
export interface NpmPackage {
  /** The name of the npm package, e.g. "@webpqc/mlkem". */
  name: string;
  description: string;
  keywords: string[];
  /**
   * The modules which an application imports by their own paths, besides the
   * whole package (mod.ts): "jwk" is ./jwk.ts, exported as "./jwk".
   */
  subpaths?: string[];
  /**
   * The other packages of this repository which the tests use, by the names
   * of their npm packages. The ones built here are used (`deno task
   * dnt:<directory>` has to be run first), and not the ones on npm, which may
   * be older than the ones which the tests are written for: by the test run
   * of dnt, and by the Cloudflare Workers test, where each is placed in
   * src/<name without the scope>/.
   */
  testPackages?: string[];
  runtimeTests?: RuntimeTests;
}

/**
 * The name of the directory under npm/ of an npm package: "webpqc-mlkem" for
 * "@webpqc/mlkem".
 */
export function npmDirName(name: string): string {
  return name.replace(/^@/, "").replace("/", "-");
}

/** The name without the scope: "mlkem" for "@webpqc/mlkem". */
function unscoped(name: string): string {
  return name.replace(/^@[^/]+\//, "");
}

async function exists(path: string): Promise<boolean> {
  try {
    await Deno.stat(path);
    return true;
  } catch (e: unknown) {
    if (!(e instanceof Deno.errors.NotFound)) {
      throw e;
    }
    return false;
  }
}

function copyTestFiles(from: string, to: string, skipped: Set<string>): void {
  ensureDirSync(to);
  for (const entry of Deno.readDirSync(from)) {
    if (skipped.has(entry.name)) continue;
    if (entry.isSymlink) {
      // copySync keeps a link as a link, also one to a directory
      copySync(`${from}/${entry.name}`, `${to}/${entry.name}`, {
        overwrite: true,
      });
    } else if (entry.isDirectory) {
      copyTestFiles(`${from}/${entry.name}`, `${to}/${entry.name}`, skipped);
    } else {
      Deno.copyFileSync(`${from}/${entry.name}`, `${to}/${entry.name}`);
    }
  }
}

/**
 * Replaces the directory `dest` with a copy of `src`. If `dest` is a link,
 * e.g. to another build output, only the link is removed: emptyDir() would
 * delete the files which it points to.
 */
async function replaceDir(src: string, dest: string): Promise<void> {
  try {
    if ((await Deno.lstat(dest)).isSymlink) {
      await Deno.remove(dest);
    }
  } catch (e: unknown) {
    if (!(e instanceof Deno.errors.NotFound)) throw e;
  }
  await emptyDir(dest);
  copySync(src, dest, { overwrite: true });
}

export async function buildNpmPackage(options: NpmPackage): Promise<void> {
  const { name } = options;
  if (!name) {
    throw new Error("The name of the npm package to build is not given");
  }
  const dirName = npmDirName(name);
  const outDir = `${NPM_DIR}/${dirName}`;
  const denoPkg = JSON.parse(await Deno.readTextFile("./deno.json"));
  const subpaths = options.subpaths ?? [];
  const testPackages = options.testPackages ?? [];
  const tests = {
    directories: ["browsers", "cloudflare"],
    generated: [],
    builtPackage: true,
    ...options.runtimeTests,
  };
  // "." is test/runtimes/ itself.
  const inRuntimes = (base: string, dir: string) =>
    dir === "." ? base : `${base}/${dir}`;
  const testOutDir = `${NPM_DIR}/test/${dirName}/runtimes`;

  for (const testPackage of testPackages) {
    const dir = npmDirName(testPackage);
    if (!await exists(`${NPM_DIR}/${dir}/esm/mod.js`)) {
      throw new Error(
        `npm/${dir} is not built: run "deno task dnt:${dir}" first`,
      );
    }
  }

  // pre build steps
  await emptyDir(outDir);
  for (const dir of tests.directories) {
    await emptyDir(inRuntimes(testOutDir, dir));
  }

  // The built packages in the Cloudflare Workers test: the directory in src/
  // of the test, and the directory under npm/ which is copied to it. A
  // directory of such a name is not copied with the tests: the built package
  // is placed at the end.
  const builtPackages: [string, string][] = [
    ...(tests.builtPackage ? [name] : []),
    ...testPackages,
  ].map((built) => [unscoped(built), npmDirName(built)]);
  const skipped = new Set([
    ...WRITTEN_BY_TOOLS,
    ...tests.generated,
    ...builtPackages.map(([dir]) => dir),
  ]);

  await build({
    // The modules which an application imports: the whole package, and each
    // part of it by its own path (see "exports" below).
    entryPoints: [
      "./mod.ts",
      ...subpaths.map((subpath) => ({
        name: `./${subpath}`,
        path: `./${subpath}.ts`,
      })),
    ],
    outDir,
    typeCheck: "both",
    test: true,
    declaration: "inline",
    scriptModule: false,
    importMap: `${NPM_DIR}/import_map.json`,
    compilerOptions: {
      // Not the default of dnt, ES2021, which has neither the fields nor the
      // private members of a class: a field becomes a call of
      // `Object.defineProperty()`, and private members `WeakMap`s with the
      // helpers of TypeScript, which a bundler keeps. ES2022 is the earliest
      // which changes nothing of the sources, and what the runtimes in
      // "engines" have.
      target: "ES2022",
      lib: ["ES2022", "DOM"],
    },
    shims: {
      deno: "dev",
    },
    // Only the tests directly under test/: test/runtimes/ has the tests for
    // the other runtimes, and may have node_modules installed for them, and
    // the tests in the other directories (test/interop/ and test/treeshake/)
    // run on Deno only, as they import the other packages of the repository
    // or run Deno.
    testPattern: "test/*.test.ts",
    package: {
      name,
      version: denoPkg.version,
      description: options.description,
      repository: {
        type: "git",
        url: "git+https://github.com/dajiaji/webpqc.git",
      },
      funding: {
        type: "github",
        url: "https://github.com/sponsors/dajiaji",
      },
      homepage: `https://github.com/dajiaji/webpqc/tree/main/packages/${
        unscoped(name)
      }#readme`,
      license: "MIT",
      main: "./esm/mod.js",
      module: "./esm/mod.js",
      types: "./esm/mod.d.ts",
      sideEffects: false,
      exports: {
        ".": {
          "types": "./esm/mod.d.ts",
          "default": "./esm/mod.js",
        },
        ...Object.fromEntries(subpaths.map((subpath) => [`./${subpath}`, {
          "types": `./esm/${subpath}.d.ts`,
          "default": `./esm/${subpath}.js`,
        }])),
        "./package.json": "./package.json",
      },
      keywords: options.keywords,
      engines: {
        "node": ">=20.0.0",
      },
      author: "Ajitomi Daisuke",
      bugs: {
        url: "https://github.com/dajiaji/webpqc/issues",
      },
      // The tests import the packages which they use by their names, which
      // the import map makes packages of npm: the ones built here, instead of
      // the versions which the import map names. They are devDependencies of
      // the test run only, and are removed below.
      ...(testPackages.length > 0
        ? {
          devDependencies: Object.fromEntries(
            testPackages.map((
              testPackage,
            ) => [testPackage, `file:../${npmDirName(testPackage)}`]),
          ),
        }
        : {}),
      // Scoped packages are private by default.
      ...(name.startsWith("@") ? { publishConfig: { access: "public" } } : {}),
    },
  });

  // post build steps
  // The tests for the browsers and Cloudflare Workers are run from a copy
  // under npm/test/: what they are run with (Playwright, Vitest and Wrangler)
  // is installed once for all the packages, in npm/node_modules (see
  // npm/package.json), which is found from there and not from the sources.
  for (const dir of tests.directories) {
    copyTestFiles(
      inRuntimes("test/runtimes", dir),
      inRuntimes(testOutDir, dir),
      skipped,
    );
  }
  Deno.copyFileSync("LICENSE", `${outDir}/LICENSE`);
  Deno.copyFileSync("README.md", `${outDir}/README.md`);

  // Mark the package as ESM at the top level, and remove what only the test
  // run of dnt needs, so that it is not in the published package.json: the
  // devDependencies (`@deno/shim-deno`, `@types/node`, `picocolors` and the
  // packages which the tests use) and the script "test". This has to be done
  // after the build because the test runner generated by dnt (test_runner.js)
  // is a CommonJS script, and it has finished by now: it does not run in a
  // package which is ESM, and it is not published (.npmignore), so "npm test"
  // could do nothing but fail.
  const pkgPath = `${outDir}/package.json`;
  const pkg = JSON.parse(await Deno.readTextFile(pkgPath));
  const esmPkg = Object.fromEntries(
    Object.entries(pkg)
      .filter(([k]) => k !== "devDependencies" && k !== "scripts")
      .flatMap(([k, v]) =>
        k === "main" ? [["type", "module"], [k, v]] : [[k, v]]
      ),
  );
  await Deno.writeTextFile(pkgPath, JSON.stringify(esmPkg, null, 2) + "\n");

  // Remove test-only files from the npm package
  const esmDir = `${outDir}/esm`;
  for (const dir of ["deps", "test"]) {
    await emptyDir(`${esmDir}/${dir}`);
    await Deno.remove(`${esmDir}/${dir}`, { recursive: true });
  }
  // The shims of the tests, and the polyfills which only the tests need, e.g.
  // of `Object.hasOwn`.
  for (const file of ["_dnt.test_shims", "_dnt.test_polyfills"]) {
    for (const ext of ["d.ts", "d.ts.map", "js"]) {
      try {
        await Deno.remove(`${esmDir}/${file}.${ext}`);
      } catch { /* ignore */ }
    }
  }

  // The npm build must not run code when it is loaded. dnt adds a polyfill,
  // which every entry point imports, for what is newer than its target (e.g.
  // `Array.prototype.findLast`): there must be none. The tests of
  // tree-shaking do not see it, as they bundle the sources.
  const polyfills = `${esmDir}/_dnt.polyfills.js`;
  if (await exists(polyfills)) {
    throw new Error(
      `${polyfills}: the sources use what dnt adds a polyfill for`,
    );
  }
  // esm/ has a package.json of its own, which dnt writes: a bundler such as
  // esbuild reads "sideEffects" from it, not from the one of the package, and
  // so keeps whatever a module runs when it is loaded, also in an application
  // which does not use the module. The same is said here, and a bundler would
  // drop such a polyfill now.
  const esmPkgPath = `${esmDir}/package.json`;
  const esm = JSON.parse(await Deno.readTextFile(esmPkgPath));
  await Deno.writeTextFile(
    esmPkgPath,
    JSON.stringify({ ...esm, sideEffects: false }, null, 2) + "\n",
  );

  // The Cloudflare Workers test imports the package built above, rather than
  // one from the npm registry, so that it tests the current sources. It is
  // placed in the copy of the test under npm/test/, and the built packages
  // which the test uses next to it for the same reason.
  for (const [dir, builtDir] of builtPackages) {
    await replaceDir(
      `${NPM_DIR}/${builtDir}/esm`,
      `${testOutDir}/cloudflare/src/${dir}`,
    );
  }
}
