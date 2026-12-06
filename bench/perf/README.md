# Performance benchmark

Compares the runtime performance of `@webpqc/mlkem`, `@webpqc/mldsa`,
`@webpqc/hqc`, `@webpqc/slhdsa` and `@webpqc/fndsa` on Node.js, Deno or Chrome
with two other implementations, using the same parameter sets as
[`bench/bundle`](../bundle/README.md):

- [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), the
  most widely used pure JavaScript implementation.
- [`@oqs/liboqs-js`](https://github.com/open-quantum-safe/liboqs-js),
  [liboqs](https://github.com/open-quantum-safe/liboqs) compiled to WebAssembly.

`@webpqc/mlkem`, `@webpqc/mldsa` and `@webpqc/slhdsa` are measured as two
libraries: `webpqc (JS)` (`useWebCrypto: false`) and `webpqc (WebCrypto)`
(`useWebCrypto: true`, delegating to the Web Cryptography API of the runtime;
`keygen` is not measured for it). As a package silently falls back to
TypeScript, the tool checks before and during the run that the Web Cryptography
API really did each operation, and leaves out (with a message) what it did not.

`@webpqc/*` packages are built from the repository sources. esbuild bundles an
adapter for each library and suite ([`src/libs.ts`](./src/libs.ts)), so that
all libraries go through the same measurement loop. Before measuring, the tool
checks that the libraries interoperate.

HQC is measured for `@webpqc/hqc` only, as neither of the other two implements
HQC v5.1. `@webpqc/fndsa` (Falcon round 3) is compared with the padded variants
of the other two, which have its fixed-size signature format.

## Runtimes

The tool runs on Node.js and runs the measurement
([`src/measure.ts`](./src/measure.ts)) in the runtime which `--runtime` names:

| `--runtime`      | Runtime                                                  |
| ---------------- | -------------------------------------------------------- |
| `node` (default) | The Node.js which runs the tool                          |
| `deno`           | The Deno in `PATH`                                       |
| `chrome`         | The installed stable Chrome, headless through Playwright |

Chrome runs on a cross-origin-isolated page, so that `performance.now()` has a
resolution of 5 µs. To install Chrome, run `npx playwright install chrome`.

## Usage

Requires Node.js >= 24, npm and Deno, and Chrome to measure on it.

```sh
cd bench/perf
npm ci
npm run bench
```

Results are written to `results.md` and `results.json`. A run of all the suites
takes several minutes, mostly for the SLH-DSA `s` parameter sets.

```sh
npm start -- --filter mlkem
npm start -- --filter mldsa65 --op sign --op verify
npm start -- --filter slhdsashake128f --time 3000 --rounds 6
npm start -- --filter mldsa --message 1024
npm start -- --runtime deno --json results.deno.json
npm start -- --runtime chrome --json results.chrome.json
```

Use `npm start -- --help` for all options and `npm run typecheck` to type-check
the tool.

## Operations

| Operation       | Suites                  | Timed                                                |
| --------------- | ----------------------- | ---------------------------------------------------- |
| `keygen`        | all                     | Key pair generation                                  |
| `encap`         | ML-KEM, HQC             | Encapsulation to a public key imported beforehand    |
| `decap`         | ML-KEM, HQC             | Decapsulation with a private key imported beforehand |
| `import+encap`  | ML-KEM, HQC             | Importing a public key, and encapsulating to it      |
| `import+decap`  | ML-KEM, HQC             | Importing a private key, and decapsulating with it   |
| `sign`          | ML-DSA, SLH-DSA, FN-DSA | Signing with a private key imported beforehand       |
| `verify`        | ML-DSA, SLH-DSA, FN-DSA | Verification with a public key imported beforehand   |
| `import+sign`   | ML-DSA, FN-DSA          | Importing a private key, and signing with it         |
| `import+verify` | ML-DSA, FN-DSA          | Importing a public key, and verifying with it        |

`@webpqc/*` holds a key in an encapsulator, decapsulator, signer or verifier,
while the other two libraries decode the key on every call. `encap`, `decap`,
`sign` and `verify` therefore measure many operations with one key, and the
`import+*` operations one operation per key; for the other two libraries both
time the same calls. A private key of `@webpqc/mlkem` and `@webpqc/mldsa` is
imported from the seed, which includes the key expansion.

The message is 64 bytes by default (`--message`), the context is empty, and
each library signs in its default way (hedged for `@webpqc` and
`@noble/post-quantum`).

## Measurement

After a warm-up (`--warmup`, default 300 ms), the measurement time (`--time`,
default 1000 ms per library) is split into `--rounds` rounds (default 4), with
the library order alternating between rounds. The reports show ops/s, the mean
time, and the 95% margin of error of the mean.

`vs webpqc (WebCrypto)`, `vs noble` and `vs liboqs (wasm)` are
`webpqc (JS) ops/s` divided by the ops/s of the library: above 1 means
`webpqc (JS)` is faster.

Results depend on the machine, the runtime and its version, which the reports
record, so compare runs only on the same environment. They are not comparable
with the benchmarks of the packages (`deno task bench`).

## Suites

Definitions are in [`src/suites.ts`](./src/suites.ts), kept in sync with
`bench/bundle`.

| Suites                              | `@webpqc` package | WebCrypto | `@noble/post-quantum` | `@oqs/liboqs-js` |
| ----------------------------------- | ----------------- | --------- | --------------------- | ---------------- |
| `mlkem512`, `mlkem768`, `mlkem1024` | `@webpqc/mlkem`   | ✓         | ✓                     | ✓                |
| `mldsa44`, `mldsa65`, `mldsa87`     | `@webpqc/mldsa`   | ✓         | ✓                     | ✓                |
| `hqc1`, `hqc3`, `hqc5`              | `@webpqc/hqc`     | -         | -                     | -                |
| `slhdsashake{128,192,256}{s,f}`     | `@webpqc/slhdsa`  | ✓         | ✓                     | ✓                |
| `fndsa512`, `fndsa1024`             | `@webpqc/fndsa`   | -         | ✓                     | ✓                |
