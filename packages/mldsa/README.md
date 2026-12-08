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

[Documentation for main](https://dajiaji.github.io/webpqc/docs/mldsa/main/)

</div>

- ✅ ML-DSA ([NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
  support: ML-DSA-44, ML-DSA-65 and ML-DSA-87.
- ✅ Written in TypeScript, with no dependencies on other libraries.
- ✅ Hedged and deterministic signing, with a context string.
- ✅ Uses the native ML-DSA of the Web Cryptography API when the runtime has it,
  and falls back to the TypeScript implementation otherwise.
- ✅ Tree-shaking friendly: key generation, the signer and the verifier are
  separated.
- ✅ Passed all the tests for the pure ML-DSA published by
  [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
  and
  [C2SP/wycheproof](https://github.com/C2SP/wycheproof/tree/main/testvectors_v1).

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited.

## Installation

`@webpqc/mldsa` is published on [JSR](https://jsr.io/@webpqc/mldsa) and
[npm](https://www.npmjs.com/package/@webpqc/mldsa). It is an ESM-only package,
and requires Node.js 20 or later.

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

// Generate a key pair. The private key is a 32-octet seed.
// The functions of ML-DSA-44 and ML-DSA-87 are also available, and
// deriveMlDsa65KeyPair(seed) derives a key pair deterministically.
const [pk, sk] = await generateMlDsa65KeyPair();

// Create a signer which holds sk, and sign any number of messages with it.
const signer = await createMlDsa65Signer(sk);
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);

// Erase the private key which the signer holds, when it is no longer needed.
signer.destroy();

// Create a verifier which holds pk, and verify signatures with it.
const verifier = await createMlDsa65Verifier(pk);
const ok = await verifier.verify(sig, msg);
// ok === true
```

A signer and a verifier have the name of their algorithm as `alg`, e.g.
`"ML-DSA-65"`: it is the name of the algorithm in the Web Cryptography API, and
the value of "alg" in JOSE
([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)).

### Signing options

A signature can be bound to a context string of at most 255 octets, which the
verifier has to pass as well. `sign` is hedged by default; passing a 32-octet
`seed` (`rnd` in FIPS 204) makes it reproducible, and 32 zero octets give the
deterministic variant of FIPS 204.

```ts
const context = new TextEncoder().encode("my protocol v1");

const sig = await signer.sign(msg, { context });
const ok = await verifier.verify(sig, msg, { context });

const deterministicSig = await signer.sign(msg, { seed: new Uint8Array(32) });
```

### Private key formats

The private key is the 32-octet seed of FIPS 204 (`xi`), which the Web
Cryptography API also uses (`raw-seed`). `createMlDsa*Signer` also accepts the
expanded form of FIPS 204 (`skEncode`), which `expandMlDsa*PrivateKey` converts
a seed to.

```ts
const expanded = await expandMlDsa65PrivateKey(sk); // 4032 octets
```

### Web Cryptography API

Key generation (`generateMlDsa*KeyPair`), a signer and a verifier delegate to
the native ML-DSA of the runtime
([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/))
if it has one, with the same results. The option `useWebCrypto` controls it:

| `useWebCrypto`     | Delegates                                                                |
| ------------------ | ------------------------------------------------------------------------ |
| `"auto"` (default) | If the runtime has the native ML-DSA, except Node.js before 24.23/26.12. |
| `true`             | If the runtime has the native ML-DSA, also on those versions of Node.js. |
| `false`            | Never.                                                                   |

```ts
const [pk, sk] = await generateMlDsa65KeyPair({ useWebCrypto: false });
const signer = await createMlDsa65Signer(sk, { useWebCrypto: false });
```

Node.js before 24.23 and 26.12 prints an `ExperimentalWarning` for its native
ML-DSA. The TypeScript implementation is also used for what is not delegated:
`deriveMlDsa*KeyPair` and `expandMlDsa*PrivateKey`, a private key in the
expanded form, signing with a `seed`, and a context string where the runtime
does not support one (Deno 2.9).

See the [documentation](https://dajiaji.github.io/webpqc/docs/mldsa/main/) for
the details of the API.

## Limitations

- HashML-DSA (the pre-hash variant of FIPS 204) is not supported.
- The external mu interface is not exposed.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
