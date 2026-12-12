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
  [Web Cryptography API](https://github.com/dajiaji/webpqc#web-cryptography-api).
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

```ts
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair();

const signer = await createMlDsa65Signer(sk);
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
signer.destroy();

const verifier = await createMlDsa65Verifier(pk);
const ok = await verifier.verify(sig, msg); // true
```

## Contributing

We welcome bug reports, feature requests and pull requests.
