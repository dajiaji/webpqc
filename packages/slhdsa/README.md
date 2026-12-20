<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/slhdsa</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/slhdsa"><img src="https://jsr.io/badges/@webpqc/slhdsa" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/slhdsa"><img src="https://img.shields.io/npm/v/@webpqc/slhdsa?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
An SLH-DSA (NIST FIPS 205) implementation written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[API reference for main](https://dajiaji.github.io/webpqc/docs/slhdsa/main/)

</div>

- ✅ Pure SLH-DSA ([NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final))
  with all twelve parameter sets: six with SHAKE and six with SHA2. Choose
  `128s`, `192s` or `256s` for smaller signatures, or `128f`, `192f` or `256f`
  for faster signing and key generation. The pre-hash variant (HashSLH-DSA) is
  unsupported.
- ✅ Dependency-free TypeScript with native SLH-DSA support via the
  [Web Cryptography API](https://github.com/dajiaji/webpqc#web-cryptography-api).
- ✅ Hedged and deterministic signing with optional context strings.
- ✅ Import key generation, signing and verification separately for smaller
  bundles.
- ✅ Passes the pure SLH-DSA test vectors from
  [NIST ACVP](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files).

> [!WARNING]
> This package is experimental and unaudited. The API may change.

## Installation

`@webpqc/slhdsa` is published on [JSR](https://jsr.io/@webpqc/slhdsa) and
[npm](https://www.npmjs.com/package/@webpqc/slhdsa). This ESM-only package
requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/slhdsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/slhdsa
# Deno:
deno add jsr:@webpqc/slhdsa
```

## Usage

TypeScript signing can block the calling thread for several seconds. Use a
worker in interactive applications.

```ts
import {
  createSlhDsaShake128sSigner,
  createSlhDsaShake128sVerifier,
  generateSlhDsaShake128sKeyPair,
} from "@webpqc/slhdsa";

const [pk, sk] = await generateSlhDsaShake128sKeyPair();

const signer = await createSlhDsaShake128sSigner(sk);
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
signer.destroy();

const verifier = await createSlhDsaShake128sVerifier(pk);
const ok = await verifier.verify(sig, msg); // true
```

Every parameter set has the same four functions. For another one, replace
`Shake128s` in their names: e.g. `Sha2128s` for SLH-DSA-SHA2-128s, or
`Shake256f` for SLH-DSA-SHAKE-256f. The TypeScript implementation is about three
times faster with SHA2 than with SHAKE.

## Contributing

We welcome bug reports, feature requests and pull requests.
