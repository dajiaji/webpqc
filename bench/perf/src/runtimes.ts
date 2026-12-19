/**
 * The runtimes which the benchmark runs in: Node.js, which runs this tool,
 * Deno, Bun, and Chrome (through Playwright).
 *
 * The measurement (measure.ts) runs in the runtime, and loads the bundles of
 * the adapters from the directory of the run. `@oqs/liboqs-js`, which is left
 * out of the bundles, is loaded from `node_modules`: Node.js and Bun resolve
 * it themselves, and Deno and Chrome through an import map. It loads the
 * module of an algorithm with a dynamic import relative to its own, which has
 * a variant for Deno, and the WebAssembly binary in it.
 */

import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { Server } from "node:http";
import { extname, join, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";

import { bundleFile } from "./build.ts";
import type { Plan } from "./measure.ts";
import { TOOL_ROOT } from "./paths.ts";
import type { Result } from "./report.ts";

export const RUNTIMES = ["node", "deno", "bun", "chrome"] as const;
export type RuntimeId = (typeof RUNTIMES)[number];

/** The runtime which ran the measurement. */
export interface RuntimeInfo {
  id: RuntimeId;
  /** e.g. `Node.js`, `Deno`, `Bun` and `Chrome`. */
  name: string;
  version: string;
}

export interface Run {
  runtime: RuntimeInfo;
  results: Result[];
}

/**
 * Runs `plan` in the runtime. The URLs of the adapters in it are relative to
 * `dir`, the directory of the run, where the bundles are.
 */
export function runIn(
  id: RuntimeId,
  plan: Plan,
  dir: string,
): Promise<Run> {
  switch (id) {
    case "node":
      return runNode(plan, dir);
    case "deno":
      return runDeno(plan, dir);
    case "bun":
      return runBun(plan, dir);
    case "chrome":
      return runChrome(plan, dir);
  }
}

const LIBOQS = "@oqs/liboqs-js";

/**
 * The import map of the subpaths of `@oqs/liboqs-js` which an adapter may
 * import, to the files of `node_modules` under `base`.
 */
async function importMap(base: string): Promise<string> {
  const dir = join(TOOL_ROOT, "node_modules", ...LIBOQS.split("/"));
  const pkg = JSON.parse(
    await readFile(join(dir, "package.json"), "utf8"),
  ) as { exports: Record<string, { import?: string }> };
  const imports: Record<string, string> = {};
  for (const [subpath, target] of Object.entries(pkg.exports)) {
    if (target.import === undefined) continue;
    const specifier = subpath === "." ? LIBOQS : `${LIBOQS}${subpath.slice(1)}`;
    imports[specifier] = new URL(
      relative(TOOL_ROOT, join(dir, target.import)).split(sep).join("/"),
      base,
    ).href;
  }
  return JSON.stringify({ imports });
}

/** The measurement, bundled for Deno, Bun and Chrome. */
async function writeMeasure(dir: string): Promise<void> {
  await writeFile(
    join(dir, "measure.mjs"),
    await bundleFile(join(TOOL_ROOT, "src", "measure.ts")),
  );
}

async function runNode(plan: Plan, dir: string): Promise<Run> {
  const { run } = await import("./measure.ts");
  const base = pathToFileURL(dir + sep).href;
  const results = await run(
    plan,
    (url) => import(new URL(url, base).href),
    (line) => process.stderr.write(line),
  );
  return {
    runtime: { id: "node", name: "Node.js", version: process.version },
    results,
  };
}

/**
 * Runs Deno, without the configuration of the repository, with what it reads
 * limited to the tool and what it writes to the result.
 */
async function runDeno(plan: Plan, dir: string): Promise<Run> {
  await writeMeasure(dir);
  await writeFile(join(dir, "plan.json"), JSON.stringify(plan));
  await writeFile(
    join(dir, "import_map.json"),
    await importMap(pathToFileURL(TOOL_ROOT + sep).href),
  );
  await writeFile(
    join(dir, "deno.mjs"),
    `import { run } from "./measure.mjs";
const plan = JSON.parse(await Deno.readTextFile(new URL("./plan.json", import.meta.url)));
const encoder = new TextEncoder();
const results = await run(
  plan,
  (url) => import(new URL(url, import.meta.url).href),
  (line) => Deno.stderr.writeSync(encoder.encode(line)),
);
await Deno.writeTextFile(
  new URL("./result.json", import.meta.url),
  JSON.stringify({ version: Deno.version.deno, results }),
);
`,
  );
  await new Promise<void>((done, fail) => {
    const child = execFile(
      "deno",
      [
        "run",
        "--no-config",
        "--no-prompt",
        `--import-map=${join(dir, "import_map.json")}`,
        `--allow-read=${TOOL_ROOT}`,
        `--allow-write=${join(dir, "result.json")}`,
        join(dir, "deno.mjs"),
      ],
      { maxBuffer: 64 * 2 ** 20 },
      (e) => (e ? fail(e) : done()),
    );
    child.stdout?.pipe(process.stdout);
    child.stderr?.pipe(process.stderr);
  });
  const { version, results } = JSON.parse(
    await readFile(join(dir, "result.json"), "utf8"),
  ) as { version: string; results: Result[] };
  return { runtime: { id: "deno", name: "Deno", version }, results };
}

/**
 * Runs Bun on the bundles, which resolve `@oqs/liboqs-js` from the
 * `node_modules` of the tool as on Node.js. Bun is kept from what it does by
 * itself in a directory: installing a package which it does not find, and
 * reading `.env` files.
 */
async function runBun(plan: Plan, dir: string): Promise<Run> {
  await writeMeasure(dir);
  await writeFile(join(dir, "plan.json"), JSON.stringify(plan));
  await writeFile(
    join(dir, "bun.mjs"),
    // The progress is written as Deno writes it, at once: process.stderr of
    // Bun fails with EPERM in a sandbox which the descriptor itself works in.
    `import { writeSync } from "node:fs";
import { run } from "./measure.mjs";
const plan = await Bun.file(new URL("./plan.json", import.meta.url)).json();
const results = await run(
  plan,
  (url) => import(new URL(url, import.meta.url).href),
  (line) => void writeSync(2, line),
);
await Bun.write(
  new URL("./result.json", import.meta.url),
  JSON.stringify({ version: Bun.version, results }),
);
`,
  );
  await new Promise<void>((done, fail) => {
    const child = execFile(
      "bun",
      ["run", "--no-install", "--no-env-file", join(dir, "bun.mjs")],
      { cwd: dir, maxBuffer: 64 * 2 ** 20 },
      (e) => (e ? fail(e) : done()),
    );
    child.stdout?.pipe(process.stdout);
    child.stderr?.pipe(process.stderr);
  });
  const { version, results } = JSON.parse(
    await readFile(join(dir, "result.json"), "utf8"),
  ) as { version: string; results: Result[] };
  return { runtime: { id: "bun", name: "Bun", version }, results };
}

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json",
  ".wasm": "application/wasm",
};

/**
 * Serves the files of the tool on the loopback interface. The page is
 * isolated from other origins, so that performance.now() has the finer
 * resolution of such a page (5 µs in Chrome, not 100 µs).
 */
function serve(): Promise<Server> {
  const server = createServer((req, res) => {
    const path = resolve(
      TOOL_ROOT,
      "." + decodeURIComponent(new URL(req.url ?? "/", "http://x").pathname),
    );
    // Only the bundles and the WebAssembly library.
    const allowed = [join(TOOL_ROOT, "dist"), join(TOOL_ROOT, "node_modules")]
      .some((root) => path.startsWith(root + sep));
    if (!allowed) {
      res.writeHead(404).end();
      return;
    }
    readFile(path).then((body) => {
      res.writeHead(200, {
        "content-type": TYPES[extname(path)] ?? "application/octet-stream",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-embedder-policy": "require-corp",
        "cache-control": "no-store",
      });
      res.end(body);
    }, () => res.writeHead(404).end());
  });
  return new Promise((done) => {
    server.listen(0, "127.0.0.1", () => done(server));
  });
}

/** Runs the latest stable Chrome which is installed, headless. */
async function runChrome(plan: Plan, dir: string): Promise<Run> {
  await writeMeasure(dir);
  const server = await serve();
  try {
    const { port } = server.address() as { port: number };
    const origin = `http://127.0.0.1:${port}/`;
    const base = new URL(
      relative(TOOL_ROOT, dir).split(sep).join("/") + "/",
      origin,
    ).href;
    await writeFile(
      join(dir, "index.html"),
      `<!DOCTYPE html>
<meta charset="utf-8">
<title>bench/perf</title>
<script type="importmap">${await importMap(origin)}</script>
`,
    );
    const { chromium } = await import("playwright");
    const browser = await chromium.launch({ channel: "chrome" });
    try {
      const page = await browser.newPage();
      await page.exposeFunction(
        "benchLog",
        (line: string) => void process.stderr.write(line),
      );
      await page.goto(`${base}index.html`);
      const isolated = await page.evaluate(() =>
        (globalThis as { crossOriginIsolated?: boolean }).crossOriginIsolated
      );
      if (isolated !== true) {
        throw new Error("The page of the benchmark is not isolated");
      }
      const results = await page.evaluate(async (plan) => {
        // Relative to the page, not to this file.
        const specifier = "./measure.mjs";
        const { run } = await import(
          specifier
        ) as typeof import("./measure.ts");
        const { benchLog: log, location } = globalThis as unknown as {
          benchLog(line: string): Promise<void>;
          location: { href: string };
        };
        return await run(
          plan,
          (url) => import(new URL(url, location.href).href),
          (line) => void log(line),
        );
      }, plan);
      return {
        runtime: { id: "chrome", name: "Chrome", version: browser.version() },
        results,
      };
    } finally {
      await browser.close();
    }
  } finally {
    server.close();
  }
}
