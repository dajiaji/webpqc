import { build, emptyDir } from "@deno/dnt";
import { copySync, ensureDirSync } from "@std/fs";

const denoPkg = JSON.parse(await Deno.readTextFile("./deno.json"));

// The npm package name to build (e.g., "@webpqc/hybridkem").
const pkgName = Deno.args[0];
// The output directory name under npm/ (e.g., "webpqc-hybridkem").
const dirName = pkgName.replace(/^@/, "").replace("/", "-");
const isScoped = pkgName.startsWith("@");

// The tests use @webpqc/mlkem as the post-quantum component: the one of this
// repository, as `deno task dnt:webpqc-mlkem` builds it, and not the one on
// npm, which may be older than the one which the tests are written for.
const ML_KEM_DIR = "webpqc-mlkem";
try {
  await Deno.stat(`../../npm/${ML_KEM_DIR}/esm/mod.js`);
} catch (e: unknown) {
  if (!(e instanceof Deno.errors.NotFound)) {
    throw e;
  }
  throw new Error(
    `npm/${ML_KEM_DIR} is not built: run "deno task dnt:webpqc-mlkem" first`,
  );
}

// pre build steps
await emptyDir(`../../npm/${dirName}`);
await emptyDir(`../../npm/test/${dirName}/runtimes/browsers`);
await emptyDir(`../../npm/test/${dirName}/runtimes/cloudflare`);

// The directories in the Cloudflare Workers test which hold the built
// package, and the built package of ML-KEM.
const BUILT_PACKAGE_DIR = "hybridkem";
const BUILT_ML_KEM_DIR = "mlkem";

// Directories of the runtime tests which are generated locally. They are left
// as they are: the build neither removes nor copies them. The built package
// is placed separately at the end.
const LOCAL_ONLY = new Set([
  "node_modules",
  ".wrangler",
  "test-results",
  BUILT_PACKAGE_DIR,
  BUILT_ML_KEM_DIR,
]);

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

function copyTestFiles(from: string, to: string): void {
  ensureDirSync(to);
  for (const entry of Deno.readDirSync(from)) {
    if (LOCAL_ONLY.has(entry.name)) continue;
    if (entry.isSymlink) {
      // copySync keeps a link as a link, also one to a directory
      copySync(`${from}/${entry.name}`, `${to}/${entry.name}`, {
        overwrite: true,
      });
    } else if (entry.isDirectory) {
      copyTestFiles(`${from}/${entry.name}`, `${to}/${entry.name}`);
    } else {
      Deno.copyFileSync(`${from}/${entry.name}`, `${to}/${entry.name}`);
    }
  }
}

await build({
  entryPoints: ["./mod.ts"],
  outDir: "../../npm/" + dirName,
  typeCheck: "both",
  test: true,
  declaration: "inline",
  scriptModule: false,
  importMap: "../../npm/import_map.json",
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
  // test/treeshake/ runs on Deno only, as it runs Deno. The tests import
  // @webpqc/mlkem, which the import map makes a package of npm: it is a
  // devDependency of the test run only, and is removed below.
  testPattern: "test/*.test.ts",
  package: {
    name: pkgName,
    version: denoPkg.version,
    description:
      "Post-quantum/traditional hybrid KEMs (MLKEM768-X25519 (X-Wing), MLKEM768-P256 and MLKEM1024-P384) written in TypeScript for various JavaScript runtimes",
    repository: {
      type: "git",
      url: "git+https://github.com/dajiaji/webpqc.git",
    },
    funding: {
      type: "github",
      url: "https://github.com/sponsors/dajiaji",
    },
    homepage:
      "https://github.com/dajiaji/webpqc/tree/main/packages/hybridkem#readme",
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
      "./package.json": "./package.json",
    },
    keywords: [
      "hybrid-kem",
      "kem",
      "x-wing",
      "xwing",
      "mlkem768-x25519",
      "mlkem768-p256",
      "mlkem1024-p384",
      "ml-kem",
      "x25519",
      "security",
      "pqc",
      "post-quantum",
    ],
    engines: {
      "node": ">=20.0.0",
    },
    // Instead of the version which the import map names: see above.
    devDependencies: {
      "@webpqc/mlkem": `file:../${ML_KEM_DIR}`,
    },
    author: "Ajitomi Daisuke",
    bugs: {
      url: "https://github.com/dajiaji/webpqc/issues",
    },
    // Scoped packages are private by default.
    ...(isScoped ? { publishConfig: { access: "public" } } : {}),
  },
});

// post build steps
// The tests for the browsers and Cloudflare Workers are run from a copy under
// npm/test/: what they are run with (Playwright, Vitest and Wrangler) is
// installed once for all the packages, in npm/node_modules (see
// npm/package.json), which is found from there and not from the sources.
copyTestFiles(
  "test/runtimes/browsers",
  `../../npm/test/${dirName}/runtimes/browsers`,
);
copyTestFiles(
  "test/runtimes/cloudflare",
  `../../npm/test/${dirName}/runtimes/cloudflare`,
);
Deno.copyFileSync("LICENSE", `../../npm/${dirName}/LICENSE`);
Deno.copyFileSync("README.md", `../../npm/${dirName}/README.md`);

const outDir = `../../npm/${dirName}`;

// Mark the package as ESM at the top level, and remove what only the test run
// of dnt needs, so that it is not in the published package.json: the
// devDependencies (`@deno/shim-deno`, `@types/node`, `picocolors` and
// `@webpqc/mlkem`, which the tests use as the post-quantum component) and the
// script "test". This has to be done after the build because the test runner
// generated by dnt (test_runner.js) is a CommonJS script, and it has finished
// by now: it does not run in a package which is ESM, and it is not published
// (.npmignore), so "npm test" could do nothing but fail.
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
for (const dir of ["esm"]) {
  await emptyDir(`${outDir}/${dir}/deps`);
  await Deno.remove(`${outDir}/${dir}/deps`, { recursive: true });
  await emptyDir(`${outDir}/${dir}/test`);
  await Deno.remove(`${outDir}/${dir}/test`, { recursive: true });
  try {
    await Deno.remove(`${outDir}/${dir}/_dnt.test_shims.d.ts`);
  } catch { /* ignore */ }
  try {
    await Deno.remove(`${outDir}/${dir}/_dnt.test_shims.d.ts.map`);
  } catch { /* ignore */ }
  try {
    await Deno.remove(`${outDir}/${dir}/_dnt.test_shims.js`);
  } catch { /* ignore */ }
}

// esm/ has a package.json of its own, which dnt writes: a bundler such as
// esbuild reads "sideEffects" from it, not from the one of the package, and
// so keeps whatever a module runs when it is loaded, also in an application
// which does not use the module. The same is said here.
for (const dir of ["esm"]) {
  // What dnt adds for what is newer than its target (e.g. `Object.hasOwn`)
  // does have side effects: a bundler would drop it now.
  const polyfills = `${outDir}/${dir}/_dnt.polyfills.js`;
  let found = true;
  try {
    await Deno.stat(polyfills);
  } catch (e: unknown) {
    if (!(e instanceof Deno.errors.NotFound)) {
      throw e;
    }
    found = false;
  }
  if (found) {
    throw new Error(
      `${polyfills}: the sources use what dnt adds a polyfill for`,
    );
  }
  const path = `${outDir}/${dir}/package.json`;
  const esm = JSON.parse(await Deno.readTextFile(path));
  await Deno.writeTextFile(
    path,
    JSON.stringify({ ...esm, sideEffects: false }, null, 2) + "\n",
  );
}

// The Cloudflare Workers test imports the package built above, rather than
// one from the npm registry, so that it tests the current sources. It is
// placed in the copy of the test under npm/test/. The built package of
// ML-KEM, which the test uses as the post-quantum component, is placed next
// to it for the same reason.
const builtPackageDir = `../../npm/test/${dirName}/runtimes/cloudflare/src`;
await replaceDir(`${outDir}/esm`, `${builtPackageDir}/${BUILT_PACKAGE_DIR}`);
await replaceDir(
  `../../npm/${ML_KEM_DIR}/esm`,
  `${builtPackageDir}/${BUILT_ML_KEM_DIR}`,
);
