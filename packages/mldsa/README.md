<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/mldsa</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/mldsa"><img src="https://jsr.io/badges/@webpqc/mldsa" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/mldsa"><img src="https://img.shields.io/npm/v/@webpqc/mldsa?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
An ML-DSA (NIST FIPS 204) implementation written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[API reference for main](https://dajiaji.github.io/webpqc/docs/mldsa/main/)

</div>

- ✅ Pure ML-DSA ([NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
  with ML-DSA-44, ML-DSA-65 and ML-DSA-87. The pre-hash variant (HashML-DSA) is
  unsupported.
- ✅ Dependency-free TypeScript with native ML-DSA support via the
  [Web Cryptography API](https://github.com/dajiaji/webpqc#web-cryptography-api-with-typescript-fallback).
- ✅ Hedged and deterministic signing with optional context strings.
- ✅ Import key generation, signing and verification separately for smaller
  bundles.
- ✅ Passes the pure ML-DSA test vectors from
  [NIST ACVP](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
  and [Wycheproof](https://github.com/C2SP/wycheproof/tree/main/testvectors_v1).

> [!WARNING]
> This package is experimental and unaudited. The API may change.

## Installation

`@webpqc/mldsa` is published on [JSR](https://jsr.io/@webpqc/mldsa) and
[npm](https://www.npmjs.com/package/@webpqc/mldsa). This ESM-only package
requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/mldsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/mldsa
# Deno:
deno add jsr:@webpqc/mldsa
```

## Usage

This example uses Web Crypto where available and supplies a TypeScript fallback
for each operation.

```ts
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });

const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
signer.destroy();

const verifier = await createMlDsa65Verifier(pk, { fallback: mlDsa65Verify });
const ok = await verifier.verify(sig, msg); // true
```

### Choosing an implementation

To require native execution, omit `fallback`. With a fallback, the runtime
policy below applies even when `forceFallback` is false. The removed
`useWebCrypto` option now causes an error.

- Omit the options to use only Web Crypto. If the operation is unavailable, the
  promise rejects with an `MlDsaError`. A bundler can drop the TypeScript
  implementation.
- Pass `{ fallback: mlDsa65Sign }` to allow the signer to use TypeScript. Use
  the matching `KeyGen` and `Verify` exports for the other operations. A
  fallback for a different operation or parameter set is rejected.
- Pass `{ fallback: mlDsa65Sign, forceFallback: true }` to always use
  TypeScript. `forceFallback: true` requires a fallback.

`deriveMlDsa*KeyPair(seed, opts)` uses Web Crypto's `getPublicKey` and takes the
same fallback as key generation. `expandMlDsa*PrivateKey(seed)` always runs in
TypeScript. Signing with an expanded private key or with a supplied `seed`
requires a signing fallback.

When a fallback is supplied, Node.js versions before 24.23 and 26.12 that print
an experimental warning use TypeScript.

With a fallback, a native signer retains a private key copy until the TypeScript
signer is created or `destroy()` is called. A verifier can check a native
rejection again in TypeScript, including on runtimes with incomplete context
support. Call `destroy()` when finished with a signer.

On every Deno version, signing and verification with a non-empty `context` use
the TypeScript fallback. Without the corresponding fallback, the operation
rejects with `MlDsaError`. An empty or omitted context can still use Web Crypto.

### Bundle size

Each row measures an ES module that re-exports one ML-DSA-65 function from the
npm build, alone or with its matching fallback, minified with esbuild.

| Operation      | Native only | With fallback |
| -------------- | ----------: | ------------: |
| Key generation |     2,129 B |      15,282 B |
| Signing        |     4,416 B |      20,099 B |
| Verification   |     3,965 B |      16,599 B |

## Contributing

We welcome bug reports, feature requests and pull requests.
