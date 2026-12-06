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

[Documentation for main](https://dajiaji.github.io/webpqc/docs/fndsa/main/)

</div>

> [!WARNING]
> FN-DSA is not standardized yet: FIPS 206 has not been published, even as a
> draft. This package implements **Falcon of the round 3 submission**
> ([Falcon specification v1.2](https://falcon-sign.info/falcon.pdf)) under the
> names which FIPS 206 is expected to use. It is **not compatible with FN-DSA**,
> which changes the hashing of the message and uses fixed-point arithmetic: the
> keys and the signatures will change when the draft is published.
>
> This package is at an early stage. The API may change, and the implementation
> has not been audited. Signing uses the floating-point arithmetic of JavaScript
> on secret values: see [Limitations](#limitations).

- ✅ Falcon-512 and Falcon-1024 of the round 3 submission, as FN-DSA-512 and
  FN-DSA-1024.
- ✅ Written in TypeScript, with no dependencies.
- ✅ The same outputs as the reference implementation, bit for bit.
- ✅ Deterministic key generation.
- ✅ Tree-shaking friendly, with the same API as [`@webpqc/mldsa`](../mldsa/):
  key generation, the signer and the verifier are separated, and verification
  uses only integers.
- ✅ Passed the Known Answer Test values of the round 3 submission (all the key
  pairs, and 199 of 200 signatures: the other one does not fit in the fixed
  signature size, so another one is sampled, as the padded format of the
  reference implementation does).

## Installation

`@webpqc/fndsa` is published on [JSR](https://jsr.io/@webpqc/fndsa) and
[npm](https://www.npmjs.com/package/@webpqc/fndsa). It is an ESM-only package,
and requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/fndsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/fndsa
# Deno:
deno add jsr:@webpqc/fndsa
```

## Usage

```ts
import {
  createFnDsa512Signer,
  createFnDsa512Verifier,
  generateFnDsa512KeyPair,
} from "@webpqc/fndsa";

// Generate a key pair. The functions of FN-DSA-1024 are also available, and
// deriveFnDsa512KeyPair(seed) derives a key pair from a 48-octet seed.
const [pk, sk] = await generateFnDsa512KeyPair();

// Create a signer which holds sk, and sign a message with it.
const signer = await createFnDsa512Signer(sk);
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);

// Erase the private key which the signer holds, when it is no longer needed.
signer.destroy();

// Create a verifier which holds pk, and verify the signature.
const verifier = await createFnDsa512Verifier(pk);
const ok = await verifier.verify(sig, msg);
// ok === true
```

## Parameter sets

Sizes are in octets:

| Parameter set | NIST security category | Public key | Private key | Signature |
| ------------- | ---------------------- | ---------- | ----------- | --------- |
| FN-DSA-512    | 1                      | 897        | 1281        | 666       |
| FN-DSA-1024   | 5                      | 1793       | 2305        | 1280      |

- The keys are in the encodings of the Falcon specification (a header octet,
  then h for a public key, and f, g and F for a private key).
- Unlike the other packages of webpqc, the private key is not a seed, as key
  generation takes much longer than decoding a key.
- The size of a signature is the one of the padded format of the reference
  implementation. `verify` also accepts the compressed format, which may be
  longer (752 and 1462 octets at most).

## Web Cryptography API

The option `useWebCrypto` is taken as in [`@webpqc/mldsa`](../mldsa/), but has
no effect so far: no runtime has FN-DSA in its Web Cryptography API. It is
there, as are the asynchronous operations, so that an application need not
change when one does.

## Performance

Rough times on a laptop (AMD Ryzen 9 6900HX, Deno 2.9, `deno task bench`):

| Parameter set | `generateFnDsa*KeyPair` | `createFnDsa*Signer` | `sign` | `verify` |
| ------------- | ----------------------- | -------------------- | ------ | -------- |
| FN-DSA-512    | 22 ms                   | 0.32 ms              | 1.2 ms | 0.04 ms  |
| FN-DSA-1024   | 68 ms                   | 0.62 ms              | 2.3 ms | 0.07 ms  |

Key generation time varies a lot, as candidates are generated until one is
suitable.

## Limitations

- It is Falcon of the round 3 submission, not FN-DSA of FIPS 206: see the
  warning above.
- Signing computes with the floating-point numbers of JavaScript on values which
  depend on the private key, as the reference implementation does. The time of
  some of these operations may depend on the operands on some processors, which
  is why FIPS 206 is expected to use fixed-point arithmetic.
- JavaScript gives no guarantee about the execution time, so side-channel
  resistance cannot be ensured in this language.
- The signature formats other than the padded and the compressed ones (the
  constant-time format, and the key-recovery mode) are not supported.

## Acknowledgements

The implementation is a port of the
[reference implementation of Falcon](https://falcon-sign.info/) by Thomas
Pornin, which is under the MIT license. Its copyright notice and license are in
[LICENSE](./LICENSE), and in a legal comment which bundlers keep.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
