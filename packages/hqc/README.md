<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/hqc</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/hqc"><img src="https://jsr.io/badges/@webpqc/hqc" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/hqc"><img src="https://img.shields.io/npm/v/@webpqc/hqc?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
An HQC (Hamming Quasi-Cyclic) implementation written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[API reference for main](https://dajiaji.github.io/webpqc/docs/hqc/main/)

</div>

- ✅ HQC-1, HQC-3 and HQC-5 from the
  [HQC v5.1 specification](https://pqc-hqc.org/resources.html).
- ✅ Dependency-free TypeScript with deterministic key generation.
- ✅ Import key generation, encapsulation and decapsulation separately for
  smaller bundles.
- ✅ Passes the known answer tests, intermediate examples and Reed-Solomon test
  vectors from the
  [v5.1.0 reference implementation](https://gitlab.com/pqc-hqc/hqc).

> [!WARNING]
> This package is experimental and unaudited. The API may change. HQC v5.1 is
> incompatible with earlier submissions and may differ from the final FIPS 207
> standard. The implementation follows the reference timing countermeasures, but
> JavaScript cannot guarantee constant-time execution.

## Installation

`@webpqc/hqc` is published on [JSR](https://jsr.io/@webpqc/hqc) and
[npm](https://www.npmjs.com/package/@webpqc/hqc). This ESM-only package requires
Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/hqc
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/hqc
# Deno:
deno add jsr:@webpqc/hqc
```

## Usage

This package currently implements all operations in TypeScript. Supply the
matching `fallback` for each factory call. Calls without one require native
support and reject with `HqcError`. Set `forceFallback: true` alongside
`fallback` to keep using TypeScript if native support becomes available.

Use `hqc3KeyGen` for both key generation and derivation, `hqc3Encap` for
encapsulation and `hqc3Decap` for both `createHqc3Decapsulator` and
`generateHqc3Decapsulator`. Substitute `1` or `5` for the other parameter sets.

```ts
import {
  createHqc3Decapsulator,
  createHqc3Encapsulator,
  generateHqc3KeyPair,
  hqc3Decap,
  hqc3Encap,
  hqc3KeyGen,
} from "@webpqc/hqc";

// The recipient shares the public key with the sender.
const [pkR, skR] = await generateHqc3KeyPair({ fallback: hqc3KeyGen });

// The sender shares only the ciphertext (ct) with the recipient.
const sender = await createHqc3Encapsulator(pkR, { fallback: hqc3Encap });
const [ct, ssS] = await sender.encap();

// The recipient recovers the shared secret.
const recipient = await createHqc3Decapsulator(skR, { fallback: hqc3Decap });
const ssR = await recipient.decap(ct);
recipient.destroy();

// ssS and ssR contain the same bytes
```

## Contributing

We welcome bug reports, feature requests and pull requests.
