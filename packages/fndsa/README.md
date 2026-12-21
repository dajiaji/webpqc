<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/fndsa</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/fndsa"><img src="https://jsr.io/badges/@webpqc/fndsa" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/fndsa"><img src="https://img.shields.io/npm/v/@webpqc/fndsa?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
An experimental FN-DSA (Falcon) implementation written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[API reference for main](https://dajiaji.github.io/webpqc/docs/fndsa/main/)

</div>

- ✅ Falcon-512 and Falcon-1024 from the
  [round 3 submission](https://falcon-sign.info/falcon.pdf).
- ✅ Dependency-free TypeScript with deterministic key generation and
  integer-only verification.
- ✅ Import key generation, signing and verification separately for smaller
  bundles.
- ✅ Matches all key pairs and 199 of 200 signatures in the round 3 known answer
  tests. The remaining signature exceeds the padded size and is resampled.

Based on
[Thomas Pornin's Falcon reference implementation](https://falcon-sign.info/)
([MIT license](./LICENSE)).

> [!WARNING]
> This package is experimental and unaudited. The API may change. The FN-DSA
> names refer to round 3 Falcon. Expect keys and signatures to change with
> FIPS 206. Signing uses floating-point arithmetic on secret values, so
> execution time may depend on the private key.

## Installation

`@webpqc/fndsa` is published on [JSR](https://jsr.io/@webpqc/fndsa) and
[npm](https://www.npmjs.com/package/@webpqc/fndsa). This ESM-only package
requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/fndsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/fndsa
# Deno:
deno add jsr:@webpqc/fndsa
```

## Usage

This package currently implements all operations in TypeScript. Supply the
matching `fallback` for each factory call. Calls without one require native
support and reject with `FnDsaError`. Set `forceFallback: true` alongside
`fallback` to keep using TypeScript if native support becomes available.

Use `fnDsa512KeyGen` for both key generation and derivation, `fnDsa512Sign` for
signing and `fnDsa512Verify` for verification. Substitute `1024` for the other
parameter set.

```ts
import {
  createFnDsa512Signer,
  createFnDsa512Verifier,
  fnDsa512KeyGen,
  fnDsa512Sign,
  fnDsa512Verify,
  generateFnDsa512KeyPair,
} from "@webpqc/fndsa";

// sk holds the encoded Falcon private key. Key generation discards the seed.
const [pk, sk] = await generateFnDsa512KeyPair({ fallback: fnDsa512KeyGen });

const signer = await createFnDsa512Signer(sk, { fallback: fnDsa512Sign });
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
signer.destroy();

const verifier = await createFnDsa512Verifier(pk, { fallback: fnDsa512Verify });
const ok = await verifier.verify(sig, msg); // true
```

## Contributing

We welcome bug reports, feature requests and pull requests.
