import { join, resolve } from "node:path";

/** status */
export const TOOL_ROOT: string = resolve(import.meta.dirname, "..");
/** Repository root */
export const REPO_ROOT: string = resolve(TOOL_ROOT, "..");
/** The files of the page which are not built: copied to {@link SITE}. */
export const PUBLIC: string = join(TOOL_ROOT, "public");
/** The output directory for the bundles which the runtimes run. */
export const DIST: string = join(TOOL_ROOT, "dist");
/** The page, as it is published. */
export const SITE: string = join(DIST, "site");
/**
 * The results of the probes. Not in {@link DIST}, so that a run which probes
 * only some of the runtimes keeps the results of the others.
 */
export const RESULTS: string = join(TOOL_ROOT, "results.json");
/**
 * The results of the bundle size benchmark (bench/bundle), whose sizes the
 * page shows.
 */
export const BUNDLE_RESULTS: string = join(
  REPO_ROOT,
  "bench",
  "bundle",
  "results.json",
);
/**
 * The results of the performance benchmark (bench/perf), whose performance
 * the page shows: those on Node.js, Chrome, Deno and Bun, as the workflow of
 * the page writes them. The runtime of each is the one which its results name.
 */
export const PERF_RESULTS: readonly string[] = [
  "results.json",
  "results.chrome.json",
  "results.deno.json",
  "results.bun.json",
].map((name) => join(REPO_ROOT, "bench", "perf", name));
/**
 * The results of its comparison by the length of the message (`--by-message`),
 * which the page shows in a tab of its own, on the same runtimes.
 */
export const BY_MESSAGE_RESULTS: readonly string[] = [
  "results.message.json",
  "results.message.chrome.json",
  "results.message.deno.json",
  "results.message.bun.json",
].map((name) => join(REPO_ROOT, "bench", "perf", name));
