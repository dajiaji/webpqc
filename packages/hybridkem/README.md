<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/hybridkem</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/hybridkem"><img src="https://jsr.io/badges/@webpqc/hybridkem" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/hybridkem"><img src="https://img.shields.io/npm/v/@webpqc/hybridkem?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
Hybrid KEMs combining ML-KEM with traditional key exchange in TypeScript.<br>
</div>
<p></p>

<div align="center">

[API reference for main](https://dajiaji.github.io/webpqc/docs/hybridkem/main/)

</div>

- ✅ MLKEM768-X25519
  ([X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/10/)),
  MLKEM768-P256 and MLKEM1024-P384 from
  [Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/#hybrid-kems).
- ✅ Uses native hybrid KEMs where available. Otherwise it combines ML-KEM with
  X25519 or ECDH. P-256 and P-384 require Web Crypto ECDH. See
  [`useWebCrypto`](https://github.com/dajiaji/webpqc#web-cryptography-api).
- ✅ No bundled ML-KEM implementation. Import only the components you need from
  [`@webpqc/mlkem`](../mlkem/).
- ✅ Passes all test vectors in Appendix B of
  [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/).

> [!WARNING]
> This package is experimental and unaudited. The API and draft formats may
> change. The optional TypeScript X25519 implementation uses `BigInt`, which has
> no constant-time guarantee.

## Installation

`@webpqc/hybridkem` is published on [JSR](https://jsr.io/@webpqc/hybridkem) and
[npm](https://www.npmjs.com/package/@webpqc/hybridkem). This ESM-only package
requires Node.js 20 or later. Install `@webpqc/mlkem` 3.1.0 or later for the
ML-KEM component.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/hybridkem @webpqc/mlkem
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/hybridkem @webpqc/mlkem
# Deno:
deno add jsr:@webpqc/hybridkem jsr:@webpqc/mlkem
```

## Usage

This example combines ML-KEM-768 and X25519 for X-Wing. Use the traditional
components only as part of a hybrid KEM.

```ts
import {
  createHybridKemDecapsulator,
  createHybridKemEncapsulator,
  createX25519Decapsulator,
  createX25519Encapsulator,
  deriveX25519KeyPair,
  generateHybridKemKeyPair,
} from "@webpqc/hybridkem";
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
} from "@webpqc/mlkem";

// The recipient shares the public key with the sender.
const [pkR, skR] = await generateHybridKemKeyPair(
  deriveMlKem768KeyPair,
  deriveX25519KeyPair,
);

// The sender shares only the ciphertext (ct) with the recipient.
const sender = await createHybridKemEncapsulator(
  pkR,
  createMlKem768Encapsulator,
  createX25519Encapsulator,
);
const [ct, ssS] = await sender.encap();

// The recipient recovers the shared secret.
const recipient = await createHybridKemDecapsulator(
  skR,
  createMlKem768Decapsulator,
  createX25519Decapsulator,
);
const ssR = await recipient.decap(ct);
recipient.destroy();

// ssS and ssR contain the same bytes
```

If the X25519 part of a public key or ciphertext is a low-order point, X-Wing
uses 32 zero bytes for the X25519 output on all runtimes. The final shared
secret still incorporates the ML-KEM shared secret.

## Contributing

We welcome bug reports, feature requests and pull requests.
