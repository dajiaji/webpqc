# Performance benchmark

Compares the runtime performance of `@webpqc/mlkem`, `@webpqc/hybridkem`,
`@webpqc/mldsa`, `@webpqc/hqc`, `@webpqc/slhdsa` and `@webpqc/fndsa` on Node.js,
Deno, Bun or Chrome with two other implementations, using the same parameter
sets as [`bench/bundle`](../bundle/README.md), and the hybrid KEMs:

- [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), the
  most widely used pure JavaScript implementation.
- [`@oqs/liboqs-js`](https://github.com/open-quantum-safe/liboqs-js),
  [liboqs](https://github.com/open-quantum-safe/liboqs) compiled to WebAssembly.

`@webpqc/mlkem`, `@webpqc/hybridkem`, `@webpqc/mldsa` and `@webpqc/slhdsa` are
measured in the two variants which an application chooses between, the same as
in `bench/bundle`:

| Library                | Application                                | Measures                                              |
| ---------------------- | ------------------------------------------ | ----------------------------------------------------- |
| `webpqc (TS fallback)` | Passes the TypeScript `fallback`: has it   | The TypeScript implementation (`forceFallback: true`) |
| `webpqc (native-only)` | Passes no fallback: has no TypeScript code | The Web Cryptography API of the runtime               |

An application with the fallbacks uses the Web Cryptography API where the
runtime has the algorithm, and is then as fast as `webpqc (native-only)`:
`forceFallback: true` makes it the TypeScript implementation on every runtime,
which is what it runs elsewhere. `webpqc (native-only)` is measured for key
generation as well. The tool checks before and during the run that the Web
Cryptography API really did each operation, and leaves out (with a message) what
it did not. FN-DSA and HQC are not in the API, and are measured only as
`webpqc (TS fallback)`.

`@webpqc/*` packages are built from the repository sources. esbuild bundles an
adapter for each library and suite ([`src/libs.ts`](./src/libs.ts)), so that all
libraries go through the same measurement loop. Before measuring, the tool
checks that the libraries interoperate.

HQC is measured for `@webpqc/hqc` only, as neither of the other two implements
HQC v5.1. `@webpqc/fndsa` (Falcon round 3) is compared with the padded variants
of the other two, which have its fixed-size signature format.

The hybrid KEMs of `@webpqc/hybridkem` (MLKEM768-X25519, MLKEM768-P256 and
MLKEM1024-P384) are compared with those of `@noble/post-quantum`, as liboqs has
none. The fallback of `webpqc (TS fallback)` is made of the two components, as
an application passes it: ML-KEM in TypeScript (`forceFallback: true`), and
X25519 or ECDH in the Web Cryptography API of the runtime, which is the only
ECDH that the package has: a hybrid KEM whose traditional component the runtime
does not have is left out. `--filter mlkem` selects them too.

`@webpqc/jose` is measured as well, with the signers and the verifiers of
`@webpqc/mldsa`, and compared with [`jose`](https://github.com/panva/jose)
(panva/jose): see [JOSE](#jose).

## Runtimes

The tool runs on Node.js and runs the measurement
([`src/measure.ts`](./src/measure.ts)) in the runtime which `--runtime` names:

| `--runtime`      | Runtime                                                  |
| ---------------- | -------------------------------------------------------- |
| `node` (default) | The Node.js which runs the tool                          |
| `deno`           | The Deno in `PATH`                                       |
| `bun`            | The Bun in `PATH`                                        |
| `chrome`         | The installed stable Chrome, headless through Playwright |

Chrome runs on a cross-origin-isolated page, so that `performance.now()` has a
resolution of 5 µs. To install Chrome, run `npx playwright install chrome`.

## Usage

Requires Node.js >= 24, npm and Deno, and Bun or Chrome to measure on it.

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
npm start -- --filter jose
npm start -- --runtime deno --json results.deno.json
npm start -- --runtime bun --json results.bun.json
npm start -- --runtime chrome --json results.chrome.json
npm start -- --by-message --json results.message.json
```

Use `npm start -- --help` for all options and `npm run typecheck` to type-check
the tool.

## Operations

| Operation       | Suites                  | Timed                                                |
| --------------- | ----------------------- | ---------------------------------------------------- |
| `keygen`        | all                     | Key pair generation                                  |
| `encap`         | KEMs                    | Encapsulation to a public key imported beforehand    |
| `decap`         | KEMs                    | Decapsulation with a private key imported beforehand |
| `import+encap`  | KEMs                    | Importing a public key, and encapsulating to it      |
| `import+decap`  | KEMs                    | Importing a private key, and decapsulating with it   |
| `sign`          | ML-DSA, SLH-DSA, FN-DSA | Signing with a private key imported beforehand       |
| `verify`        | ML-DSA, SLH-DSA, FN-DSA | Verification with a public key imported beforehand   |
| `import+sign`   | ML-DSA, FN-DSA          | Importing a private key, and signing with it         |
| `import+verify` | ML-DSA, FN-DSA          | Importing a public key, and verifying with it        |

`@webpqc/*` holds a key in an encapsulator, decapsulator, signer or verifier,
while the other two libraries decode the key on every call. `encap`, `decap`,
`sign` and `verify` therefore measure many operations with one key, and the
`import+*` operations one operation per key; for the other two libraries both
time the same calls. A private key of `@webpqc/mlkem`, `@webpqc/hybridkem` and
`@webpqc/mldsa` is imported from the seed, which includes the key expansion.

The message is 64 bytes by default (`--message`), the context is empty, and each
library signs in its default way (hedged for `@webpqc` and
`@noble/post-quantum`).

## JOSE

The suites `josemldsa44`, `josemldsa65` and `josemldsa87` sign and verify JWSs
and JWTs of ML-DSA ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)),
with keys as JWKs of the key type "AKP". `--filter mldsa` selects them too.

| Library                | Measured                                                             |
| ---------------------- | -------------------------------------------------------------------- |
| `webpqc (TS fallback)` | `@webpqc/jose` with `@webpqc/mldsa`, `forceFallback: true`           |
| `webpqc (native-only)` | `@webpqc/jose` with `@webpqc/mldsa`, no fallback                     |
| `panva/jose`           | `jose`, which signs and verifies with the Web Cryptography API alone |

`webpqc (native-only)` and `panva/jose` both leave ML-DSA to the runtime, so the
reports also have their ratio, `webpqc (native-only) vs panva/jose`. On a
runtime which does not have ML-DSA in its Web Cryptography API, only
`webpqc (TS fallback)` is measured, and the JWK Thumbprint of `panva/jose`.

| Operation           | Timed                                                                                        |
| ------------------- | -------------------------------------------------------------------------------------------- |
| `jws-sign`          | Signing a JWS with a private key imported beforehand                                         |
| `jws-verify`        | Verifying a JWS with a public key imported beforehand                                        |
| `jwt-sign`          | Signing a JWT with a private key imported beforehand                                         |
| `jwt-verify`        | Verifying a JWT with a public key imported beforehand                                        |
| `import+jwt-sign`   | Importing a private JWK, and signing a JWT with it                                           |
| `import+jwt-verify` | Importing a public JWK, and verifying a JWT with it                                          |
| `thumbprint`        | The JWK Thumbprint ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html)) of a public key |

- The payload of the JWS is the message (`--message`). The JWT has "iss", "sub",
  "aud", "iat" and "exp", and its verification checks "typ", "iss", "aud" and
  the times.
- Every library verifies the same JWS and JWT, which `webpqc (TS fallback)`
  signed.
- A key is imported from a JWK: to a signer or a verifier of `@webpqc/mldsa`
  (`importPrivateJwk()` and `importPublicJwk()` of `@webpqc/jose` give it the
  octets), or to a `CryptoKey` by `importJWK()` of `jose`. The `import+*`
  operations import a copy of the JWK each time.
- `thumbprint` takes the public key in the form which the library has it in: its
  octets for `@webpqc/jose`, and the JWK for `jose`. It is not measured for
  `webpqc (native-only)`, which is the same code as `webpqc (TS fallback)`.
- Before measuring, the tool checks with a key pair of each library that all of
  them compute the same JWK Thumbprint, and that each verifies the JWS and the
  JWT of every library, and rejects the JWS with another payload and the JWT for
  another audience.

## Traditional algorithms

The same run also measures four traditional algorithms in the Web Cryptography
API of the runtime, with no library: ECDSA and ECDH with P-256, Ed25519 and
X25519 (suites `ecdsap256`, `ecdhp256`, `ed25519` and `x25519`). They are what
an application has before it moves to a post-quantum algorithm, so that the
results tell what moving costs on the same machine. The reports have them in a
table of their own, and the results under the library `webcrypto`.

Each operation takes and gives octets where that of `@webpqc/*` does:

- `keygen` generates a key pair and exports both keys: the public key as `raw`,
  and the private key as PKCS #8.
- `sign` and `verify` are those of the API, with a key imported beforehand;
  ECDSA hashes with SHA-256.
- `encap` of ECDH and X25519 generates an ephemeral key pair, derives the shared
  secret (32 octets) with the public key of the recipient, which was imported
  beforehand, and exports the ephemeral public key, which is sent in place of a
  ciphertext. `decap` imports that public key, and derives the shared secret
  with the private key, which was imported beforehand. No key derivation
  function follows.

A suite which the runtime does not have is left out. `--by-message` does not
measure them.

## By message size

`--by-message` compares the two variants of `@webpqc/*` with each other, by the
length of the message, instead of the libraries. Which of the two is faster
depends on it: a call of the Web Cryptography API has a cost of its own, and the
message is hashed by the runtime or in TypeScript. It tells an application
whether to force the TypeScript implementation (`forceFallback: true`) for the
messages which it has.

```sh
npm start -- --by-message
npm start -- --by-message --runtime deno --json results.message.deno.json
npm start -- --by-message --filter mldsa65 --message 32 --message 4096
```

- It measures `sign` and `verify` of ML-DSA and SLH-DSA, as
  `webpqc (TS fallback)` and `webpqc (native-only)` only, with each length:
  10, 100, 1,000, 10,000, 100,000 and 1,000,000 bytes by default, or those of
  `--message`, which is repeatable here.
- A suite which the runtime does not have in its Web Cryptography API is left
  out, as there is nothing to compare: all of SLH-DSA on Node.js, for example.
- Signing with the SLH-DSA `s` parameter sets is left out: it takes seconds, of
  which hashing a megabyte is about a hundredth at most, so that the length of
  the message does not change what the benchmark without `--by-message` says of
  it. Their verification is measured.
- The libraries are checked for interoperability with a message of each length.
- A key encapsulation mechanism takes no message: there is nothing to compare by
  it for ML-KEM.
- The results have the length of the message with each operation (`message`),
  and the reports a row for each length.

## Measurement

After a warm-up (`--warmup`, default 300 ms), the measurement time (`--time`,
default 1000 ms per library) is split into `--rounds` rounds (default 4), with
the library order alternating between rounds. The reports show ops/s, the mean
time, and the 95% margin of error of the mean.

`vs webpqc (native-only)`, `vs noble`, `vs liboqs (wasm)` and `vs panva/jose`
are `webpqc (TS fallback) ops/s` divided by the ops/s of the library: above 1
means `webpqc (TS fallback)` is faster.

Results depend on the machine, the runtime and its version, which the reports
record, so compare runs only on the same environment. They are not comparable
with the benchmarks of the packages (`deno task bench`).

## Suites

Definitions are in [`src/suites.ts`](./src/suites.ts), kept in sync with
`bench/bundle`, which does not measure the hybrid KEMs.

| Suites                                    | `@webpqc` package   | native-only | `@noble/post-quantum` | `@oqs/liboqs-js` |
| ----------------------------------------- | ------------------- | ----------- | --------------------- | ---------------- |
| `mlkem512`, `mlkem768`, `mlkem1024`       | `@webpqc/mlkem`     | ✓           | ✓                     | ✓                |
| `hybridmlkem{768x25519,768p256,1024p384}` | `@webpqc/hybridkem` | ✓           | ✓                     | -                |
| `mldsa44`, `mldsa65`, `mldsa87`           | `@webpqc/mldsa`     | ✓           | ✓                     | ✓                |
| `hqc1`, `hqc3`, `hqc5`                    | `@webpqc/hqc`       | -           | -                     | -                |
| `slhdsashake{128,192,256}{s,f}`           | `@webpqc/slhdsa`    | ✓           | ✓                     | ✓                |
| `fndsa512`, `fndsa1024`                   | `@webpqc/fndsa`     | -           | ✓                     | ✓                |

The JOSE suites are described [above](#jose).
