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

[Documentation for main](https://dajiaji.github.io/webpqc/docs/slhdsa/main/)

</div>

- ✅ SLH-DSA ([NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)): the
  six parameter sets with SHAKE (SLH-DSA-SHAKE-128s, -128f, -192s, -192f, -256s
  and -256f).
- ✅ Written in TypeScript, with no dependencies.
- ✅ Hedged and deterministic signing, with a context string, and deterministic
  key generation.
- ✅ Uses the native SLH-DSA of the Web Cryptography API when the runtime has
  it, and falls back to the TypeScript implementation otherwise.
- ✅ Tree-shaking friendly, with the same API style as
  [`@webpqc/mldsa`](../mldsa/): key generation, the signer and the verifier are
  separated.
- ✅ Passed all the tests for the pure SLH-DSA with SHAKE published by
  [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files).

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited.

## Installation

`@webpqc/slhdsa` is published on [JSR](https://jsr.io/@webpqc/slhdsa) and
[npm](https://www.npmjs.com/package/@webpqc/slhdsa). It is an ESM-only package,
and requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/slhdsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/slhdsa
# Deno:
deno add jsr:@webpqc/slhdsa
```

## Usage

```ts
import {
  createSlhDsaShake128sSigner,
  createSlhDsaShake128sVerifier,
  generateSlhDsaShake128sKeyPair,
} from "@webpqc/slhdsa";

// Generate a key pair. Each parameter set has its functions, and
// deriveSlhDsaShake128sKeyPair(seed) derives a key pair from 3n octets.
const [pk, sk] = await generateSlhDsaShake128sKeyPair();

// Create a signer which holds sk, and sign messages with it.
const signer = await createSlhDsaShake128sSigner(sk);
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);

// Create a verifier which holds pk, and verify signatures with it.
const verifier = await createSlhDsaShake128sVerifier(pk);
const ok = await verifier.verify(sig, msg);
// ok === true

// Erase the private key which the signer holds, when it is no longer needed.
signer.destroy();
```

### Signing options

A signature can be bound to a context string of at most 255 octets, which the
verifier has to pass as well. `sign` is hedged by default; `deterministic: true`
gives the deterministic variant of FIPS 205, and an n-octet `seed` (`addrnd`)
makes the hedged variant reproducible.

```ts
const context = new TextEncoder().encode("my protocol v1");

const sig = await signer.sign(msg, { context });
const ok = await verifier.verify(sig, msg, { context });

const deterministicSig = await signer.sign(msg, { deterministic: true });
```

### Web Cryptography API

Key generation (`generateSlhDsa*KeyPair`), a signer and a verifier delegate to
the native SLH-DSA of the runtime
([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/))
if it has one, with the same results. The option `useWebCrypto` controls it:

| `useWebCrypto`     | Delegates                                               |
| ------------------ | ------------------------------------------------------- |
| `"auto"` (default) | If the runtime has the native SLH-DSA, except Node.js.  |
| `true`             | If the runtime has the native SLH-DSA, also on Node.js. |
| `false`            | Never.                                                  |

```ts
const [pk, sk] = await generateSlhDsaShake128fKeyPair({ useWebCrypto: false });
const signer = await createSlhDsaShake128fSigner(sk, { useWebCrypto: false });
```

Deno has the native SLH-DSA as of 2.9; Node.js has none so far. The TypeScript
implementation is also used for `deriveSlhDsa*KeyPair`, for signing with a
`seed` or `deterministic: true`, and for a context string where the runtime does
not support one. The native one is not faster on Deno 2.9, but signing does not
block the thread.

## Parameter sets

`s` parameter sets have small signatures, and `f` ones are fast at key
generation and signing. Sizes are in octets.

| Parameter set      | Security category | n  | Public key | Private key | Signature |
| ------------------ | ----------------- | -- | ---------- | ----------- | --------- |
| SLH-DSA-SHAKE-128s | 1                 | 16 | 32         | 64          | 7856      |
| SLH-DSA-SHAKE-128f | 1                 | 16 | 32         | 64          | 17088     |
| SLH-DSA-SHAKE-192s | 3                 | 24 | 48         | 96          | 16224     |
| SLH-DSA-SHAKE-192f | 3                 | 24 | 48         | 96          | 35664     |
| SLH-DSA-SHAKE-256s | 5                 | 32 | 64         | 128         | 29792     |
| SLH-DSA-SHAKE-256f | 5                 | 32 | 64         | 128         | 49856     |

The TypeScript implementation computes on the calling thread, so signing blocks
it for up to seconds: run it in a worker where that matters. Rough times on a
laptop (`deno task bench`):

| Parameter set      | Key generation | Signing | Verification |
| ------------------ | -------------- | ------- | ------------ |
| SLH-DSA-SHAKE-128s | 0.5 s          | 3.5 s   | 7 ms         |
| SLH-DSA-SHAKE-128f | 7 ms           | 0.2 s   | 13 ms        |
| SLH-DSA-SHAKE-192s | 0.7 s          | 6 s     | 8 ms         |
| SLH-DSA-SHAKE-192f | 10 ms          | 0.3 s   | 21 ms        |
| SLH-DSA-SHAKE-256s | 0.4 s          | 5 s     | 13 ms        |
| SLH-DSA-SHAKE-256f | 28 ms          | 0.6 s   | 24 ms        |

## Limitations

- The parameter sets with SHA2 (SLH-DSA-SHA2-\*) are not supported.
- HashSLH-DSA (the pre-hash variant of FIPS 205) is not supported.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
