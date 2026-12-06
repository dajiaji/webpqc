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

[Documentation for main](https://dajiaji.github.io/webpqc/docs/hqc/main/)

</div>

- ✅ HQC ([HQC specifications v5.1](https://pqc-hqc.org/resources.html)): HQC-1,
  HQC-3 and HQC-5.
- ✅ Written in TypeScript, with no dependencies.
- ✅ Deterministic key generation, and constant-time ciphertext validation.
- ✅ Follows the timing countermeasures of the reference implementation.
- ✅ Tree-shaking friendly, with the same API as [`@webpqc/mlkem`](../mlkem/):
  key generation, encapsulation and decapsulation are separated.
- ✅ Passed all the tests published with the
  [reference implementation v5.1.0](https://gitlab.com/pqc-hqc/hqc): the KAT
  values, the examples with intermediate values, and the Reed-Solomon test
  vectors.

> [!WARNING]
> HQC was selected by NIST in March 2025, but FIPS 207 has not been finalized.
> This package implements the HQC specifications v5.1 (2026-11-09), and its
> outputs will change if the standard differs. It is not compatible with earlier
> versions of HQC, such as the one of the fourth round.
>
> This package is at an early stage. The API may change, and the implementation
> has not been audited.

## Installation

`@webpqc/hqc` is published on [JSR](https://jsr.io/@webpqc/hqc) and
[npm](https://www.npmjs.com/package/@webpqc/hqc). It is an ESM-only package, and
requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/hqc
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/hqc
# Deno:
deno add jsr:@webpqc/hqc
```

## Usage

```ts
import {
  createHqc3Decapsulator,
  createHqc3Encapsulator,
  generateHqc3KeyPair,
} from "@webpqc/hqc";

// A recipient generates a key pair. The private key is a 32-octet seed.
// The functions of HQC-1 and HQC-5 are also available, and
// deriveHqc3KeyPair(seed) derives a key pair deterministically.
const [pkR, skR] = await generateHqc3KeyPair();

// A sender encapsulates to pkR.
const sender = await createHqc3Encapsulator(pkR);
const [ct, ssS] = await sender.encap();

// The recipient decapsulates ct with skR.
const recipient = await createHqc3Decapsulator(skR);
const ssR = await recipient.decap(ct);

// Erase the private key which the decapsulator holds.
recipient.destroy();

// ssS and ssR contain the same bytes
```

### Ephemeral key pairs

`generateHqc*Decapsulator` generates a key pair for one exchange, and resolves
to the public key and a decapsulator which already holds the private key.

```ts
const [pk, recipient] = await generateHqc3Decapsulator();
```

## Parameter sets

Sizes are in octets:

| Parameter set | NIST security category | Public key | Private key | Ciphertext | Shared secret |
| ------------- | ---------------------- | ---------- | ----------- | ---------- | ------------- |
| HQC-1         | 1                      | 2241       | 32          | 4433       | 32            |
| HQC-3         | 3                      | 4514       | 32          | 8978       | 32            |
| HQC-5         | 5                      | 7237       | 32          | 14421      | 32            |

The private key is in the compressed format of the specifications: the 32-octet
seed which the key pair is derived from (`seed_kem`).

## Web Cryptography API

The option `useWebCrypto` is taken as in [`@webpqc/mlkem`](../mlkem/), but has
no effect so far: no runtime has HQC in its Web Cryptography API. It is there,
as are the asynchronous operations, so that an application need not change when
one does.

## Performance

HQC is slower than ML-KEM, as it multiplies polynomials of 17669 to 57637
coefficients without using the sparsity of the secret operand. Rough times on a
laptop (AMD Ryzen 9 6900HX, Deno 2.9, `deno task bench`):

| Parameter set | `generateHqc*KeyPair` | `encap` | `decap` |
| ------------- | --------------------- | ------- | ------- |
| HQC-1         | 0.9 ms                | 1.7 ms  | 2.5 ms  |
| HQC-3         | 2.6 ms                | 5.1 ms  | 7.7 ms  |
| HQC-5         | 4.7 ms                | 9.2 ms  | 14 ms   |

`createHqc*Decapsulator` takes about the time of the key generation, as it
derives the key pair from the private key.

## Limitations

- The expanded format of the private key is not supported.
- JavaScript gives no guarantee about the execution time. The code avoids
  secret-dependent branches, table lookups, divisions and floating-point
  operations, but side-channel resistance cannot be ensured in this language.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
