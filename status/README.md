# State of PQC in Web Runtimes

The source of <https://dajiaji.github.io/webpqc/status/>: a page which shows
which JavaScript runtimes have ML-KEM, ML-DSA, SLH-DSA and the hybrid KEMs in
the Web Cryptography API
([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)),
and what `@webpqc/mlkem`, `@webpqc/mldsa`, `@webpqc/slhdsa` and
`@webpqc/hybridkem` do on each of them.

## How it works

The statuses are not taken from documentation. A probe
([`src/probe.ts`](./src/probe.ts)) calls the API on each runtime: it generates,
exports and imports keys, runs the operations with every key the runtime gave,
and checks the results against the TypeScript implementations of `@webpqc/*`.
There is a check for each method (`generateKey`, `exportKey`/`importKey` per
format, `encapsulateBits`/`decapsulateBits`, `sign`/`verify` without and with a
context) and for interoperability with `@webpqc/*`. A feature is `yes` if all
its checks passed, `no` if none did, and `partial` otherwise.

The probe also watches the calls of `crypto.subtle` made by `@webpqc/*`, to see
per operation whether a package delegated to the native implementation or fell
back to TypeScript, and why. Key generation counts like the other operations: it
is native only if the public key which the package returned is the one of the
key pair which `generateKey` gave. A package is "all via Web Crypto" only if
every operation, key generation included, was native. `@webpqc/hybridkem` is run
with the ML-KEM of `@webpqc/mlkem`, and with its TypeScript X25519 for the
runtimes which have none. Where a hybrid KEM is not delegated as a whole, the
probe tells which of its components the Web Cryptography API did: ML-KEM by the
same rule as above (its ciphertext is the one in the hybrid ciphertext; its key
pair is derived from the seed in TypeScript), X25519 unless the TypeScript
X25519 was called, and ECDH always, as `@webpqc/hybridkem` has ECDH only through
the API. Such an operation is shown as "components", and counts as partly via
Web Crypto.

Results of a probe before version 12 did not watch key generation: it is shown
as "not watched" there, and such a package is at most "partly via Web Crypto".
Results of a probe before version 13 have nothing of `@webpqc/slhdsa` with the
SHA2 parameter sets, which it did not have yet: they are shown as "?" there.

`@webpqc/slhdsa` is run with every parameter set. The ones for small signatures
(`s`) take seconds in TypeScript and minutes without a JIT compiler. The runtime
is checked against fixed test key pairs of them, while `@webpqc/slhdsa`
generates its own key pairs as an application does. The page probes the browser
which opens it when its **check** button is pressed, in a worker; if it cannot,
it probes in the main thread without the `s` parameter sets.

FN-DSA (`@webpqc/fndsa`) and HQC (`@webpqc/hqc`) are shown in gray: they are not
in the Web Cryptography API, so only `@webpqc/*` in TypeScript is checked.

The probe runs on Node.js, Deno, Bun, [LLRT](https://github.com/awslabs/llrt),
[Electron](https://www.electronjs.org/) (as Node.js), Cloudflare Workers
([workerd](https://github.com/cloudflare/workerd), with and without
`webcrypto_modern_algorithms`),
[Fastly Compute](https://www.fastly.com/products/edge-compute)
([@fastly/js-compute](https://github.com/fastly/js-compute-runtime), run by
[Viceroy](https://github.com/fastly/Viceroy)), Chromium, Firefox, WebKit, Chrome
and Edge (with [Playwright](https://playwright.dev/)),
[Servo](https://servo.org/), [Ladybird](https://ladybird.org/), Safari (on
macOS, with `safaridriver`), and the browser which opens the page. A runtime
which is not installed is skipped.

The probe is bundled with `@webpqc/*` from the sources of this repository, not
from the released packages. Each result records the version of each package (in
its `deno.json`) and the revision of the repository, with `-dirty` if the
packages or the tool had changes which were not committed. The page shows them
above the tables of webpqc: once if all the runtimes were probed with the same
sources, and else for each set of runtimes, as a run can probe only some of
them. The sources at a revision may be later than the release of the version.

The page also shows bundle sizes and performance, taken from the results of the
[bundle size benchmark](../bench/bundle/) (esbuild) and the
[performance benchmark](../bench/perf/) (Chrome, Node.js, Deno and Bun). Both
are shown for the two variants of `@webpqc/*` which an application chooses
between: _native-only_, which passes no fallback, and _with TS fallback_.
Without those results, the page leaves them out. The performance has the hybrid
KEMs of `@webpqc/hybridkem` as well, which the sizes do not: their fallback is
ML-KEM in TypeScript with X25519 or ECDH in the Web Cryptography API, and liboqs
has none to compare them with. Under each table, at the end of
its tab, is what the benchmark recorded of how it was measured, and a link above
the table scrolls to it: for the sizes, the bundler with its version and
options; for the performance, the runtime, the processor (with the instruction
set extensions which the benchmark can tell on Linux), the memory, the operating
system, the runner of GitHub Actions if it ran there, and the measurement time.
What the results of an earlier benchmark do not have is left out.

A tab of its own compares the same two variants by the size of the message, from
the results of the performance benchmark with `--by-message`: the operations per
second of signing and verification, native-only and with the TypeScript
implementation forced, for each size, and which of the two is faster, with how
many times. They are taken for as fast as each other where the confidence
intervals of their mean times overlap, and the page does not say which is faster
where a result has a single sample, whose margin of error is not known. It lists what the runtime has natively, of
ML-DSA and SLH-DSA; signing with the SLH-DSA `s` parameter sets is not in the
results.

Another tab, "PQ vs Traditional", shows what moving from a traditional algorithm
to a post-quantum one costs, beside ECDSA and ECDH with P-256 or Ed25519 and
X25519, whichever is chosen. Its first table has the sizes of the public key and
of the signature or the ciphertext, which are those of the specifications and
are in the page itself ([`src/page.ts`](./src/page.ts)), with how many times
those of the traditional algorithm they are, and the length in base64url. Its
second table has the time of each operation, native-only and with the TypeScript
implementation forced, beside that of the traditional algorithm in the Web
Cryptography API of the same runtime, and the ratio of the two. The times are of
the same results as the performance: the benchmark measures the traditional
algorithms in the same run. Results of an earlier benchmark, which did not, have
no comparison.

## Usage

Requires Node.js >= 24, npm and Deno.

```sh
cd status
npm ci
npx playwright install
npm run collect
npm run preview
```

`npm run collect` probes the runtimes, writes `results.json`, and builds the
page in `dist/site`; `npm run preview` serves it at <http://127.0.0.1:8080/>.

For the sizes and the performance, run the benchmarks first:

```sh
# bench/bundle
npm start -- --bundler esbuild --json results.json
# bench/perf
npm start -- --runtime node --json results.json
npm start -- --runtime chrome --json results.chrome.json
npm start -- --runtime deno --json results.deno.json
npm start -- --runtime bun --json results.bun.json
# bench/perf, by message size
npm start -- --by-message --runtime node --json results.message.json
npm start -- --by-message --runtime chrome --json results.message.chrome.json
npm start -- --by-message --runtime deno --json results.message.deno.json
npm start -- --by-message --runtime bun --json results.message.bun.json
```

or give their paths with `--bundle <path>`, `--perf <path>` and
`--by-message <path>` (the last two repeatable).

To probe only some runtimes, keeping the results of the others, or to rebuild
the page from the existing results:

```sh
npm run collect -- --only deno --only chromium
npm run build
```

Each major version of Node.js has its own column. To probe another one than the
Node.js which runs the tool, give its path:

```sh
npm run collect -- --only node --node /path/to/node
```

`npm run collect` exits with 2 if it built the page but could not probe some
runtime (the page keeps its last result), and with 1 on any other failure. Use
`npm run collect -- --help` for all options and `npm run typecheck` to
type-check the tool.

The same can be done with `deno task` from the root of the repository:
`status:install`, `status:collect`, `status:build`, `status:serve`, and `status`
(build and serve, without probing).

Each run first syncs the copies of [packages/sha3](../packages/sha3/) into the
packages with Deno (`scripts/sync_sha3.ts`). esbuild then bundles the probe and
`@webpqc/*` (from `packages/<name>/mod.ts`) for the runtimes: `dist/cli.js` for
the server-side runtimes, `dist/worker.js` for workerd, `dist/fastly.js` for
Fastly Compute (compiled to WebAssembly by `js-compute-runtime` when it is
probed), and `dist/site/` for the browsers and the page.

## Publication

The `pages` job of [pages.yml](../.github/workflows/pages.yml) runs the tool
with Node.js 24 and 26 (and probes Node.js 22 by path), and publishes
`dist/site` to GitHub Pages every day, from the `main` branch. It takes hours,
so it does not run on a push: start the workflow by hand to publish a change at
once. Safari is probed by the `status-safari` job on macOS, whose results are
merged by the `pages` job.
