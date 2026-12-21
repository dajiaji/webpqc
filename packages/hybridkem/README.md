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
- ✅ Uses the native hybrid KEMs of the Web Cryptography API. Where the runtime
  does not have them, it combines ML-KEM with X25519 or ECDH, which an
  application passes as a fallback. P-256 and P-384 require Web Crypto ECDH.
- ✅ Tree-shaking friendly: an application which passes no fallback bundles
  neither the combiner nor a hash function, about 3.5 KB minified for an
  operation.
- ✅ No bundled ML-KEM implementation. A fallback takes the functions of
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
requires Node.js 20 or later. A fallback needs `@webpqc/mlkem` 4.0.0 or later
for the ML-KEM component.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/hybridkem @webpqc/mlkem
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/hybridkem @webpqc/mlkem
# Deno:
deno add jsr:@webpqc/hybridkem jsr:@webpqc/mlkem
```

## Usage

This example uses MLKEM768-X25519 (X-Wing), with ML-KEM-768 and X25519 as the
fallback for the runtimes which do not have it. The functions of MLKEM768-P256
and MLKEM1024-P384 are used in the same way.

```ts
import {
  createMlKem768X25519Decapsulator,
  createMlKem768X25519Encapsulator,
  createX25519Decapsulator,
  createX25519Encapsulator,
  deriveX25519KeyPair,
  generateMlKem768X25519KeyPair,
  hybridKemDecap,
  hybridKemEncap,
  hybridKemKeyGen,
} from "@webpqc/hybridkem";
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
  mlKem768Decap,
  mlKem768Encap,
  mlKem768KeyGen,
} from "@webpqc/mlkem";

// The recipient shares the public key with the sender.
const [pkR, skR] = await generateMlKem768X25519KeyPair({
  fallback: hybridKemKeyGen(deriveMlKem768KeyPair, deriveX25519KeyPair, {
    pq: { fallback: mlKem768KeyGen },
  }),
});

// The sender shares only the ciphertext (ct) with the recipient.
const sender = await createMlKem768X25519Encapsulator(pkR, {
  fallback: hybridKemEncap(
    createMlKem768Encapsulator,
    createX25519Encapsulator,
    { pq: { fallback: mlKem768Encap } },
  ),
});
const [ct, ssS] = await sender.encap();

// The recipient recovers the shared secret.
const recipient = await createMlKem768X25519Decapsulator(skR, {
  fallback: hybridKemDecap(
    createMlKem768Decapsulator,
    createX25519Decapsulator,
    { pq: { fallback: mlKem768Decap } },
  ),
});
const ssR = await recipient.decap(ct);
recipient.destroy();

// ssS and ssR contain the same bytes
```

If the X25519 part of a public key or ciphertext is a low-order point, X-Wing
uses 32 zero bytes for the X25519 output on all runtimes. The final shared
secret still incorporates the ML-KEM shared secret.

### Web Cryptography API and fallbacks

The functions of a hybrid KEM use the native one of the runtime. Not every
runtime has it: Node.js has the three, Chromium has MLKEM768-X25519 only, and
Firefox, Safari, Deno and Bun have none so far. A fallback does the same there
with the components of the hybrid KEM, and gives the same keys, ciphertexts and
shared secrets. It is made of the functions of the two components:

| Functions of a hybrid KEM            | `fallback`                           |
| ------------------------------------ | ------------------------------------ |
| `generate*KeyPair`, `derive*KeyPair` | `hybridKemKeyGen(derivePq, deriveT)` |
| `create*Encapsulator`                | `hybridKemEncap(createPq, createT)`  |
| `create*Decapsulator`                | `hybridKemDecap(createPq, createT)`  |

| Hybrid KEM      | Functions          | ML-KEM, from `@webpqc/mlkem` | Traditional component |
| --------------- | ------------------ | ---------------------------- | --------------------- |
| MLKEM768-X25519 | `*MlKem768X25519*` | `*MlKem768*`                 | `*X25519*`            |
| MLKEM768-P256   | `*MlKem768P256*`   | `*MlKem768*`                 | `*P256*`              |
| MLKEM1024-P384  | `*MlKem1024P384*`  | `*MlKem1024*`                | `*P384*`              |

Use the traditional components only as part of a hybrid KEM. A fallback of
another hybrid KEM or of another operation is rejected.

The components are used as an application passes them, and take their own
options as `pq` and `t`. The functions of `@webpqc/mlkem` use the native ML-KEM
of the runtime, and its TypeScript implementation where they are given it as
`pq.fallback`, as above. X25519 is the one of the Web Cryptography API, and
`x25519`, the TypeScript implementation of this package, where it is given as
`t.fallback`. P-256 and P-384 take no options: they need the ECDH of the Web
Cryptography API.

```ts
import {
  createMlKem768X25519Encapsulator,
  createX25519Encapsulator,
  deriveX25519KeyPair,
  generateMlKem768X25519KeyPair,
  hybridKemEncap,
  hybridKemKeyGen,
  x25519,
} from "@webpqc/hybridkem";
import {
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
  mlKem768Encap,
  mlKem768KeyGen,
} from "@webpqc/mlkem";

const [pkR] = await generateMlKem768X25519KeyPair({
  fallback: hybridKemKeyGen(deriveMlKem768KeyPair, deriveX25519KeyPair, {
    pq: { fallback: mlKem768KeyGen },
    t: { fallback: x25519 },
  }),
});

// Also for a runtime which has neither ML-KEM nor X25519.
const sender = await createMlKem768X25519Encapsulator(pkR, {
  fallback: hybridKemEncap(
    createMlKem768Encapsulator,
    createX25519Encapsulator,
    { pq: { fallback: mlKem768Encap }, t: { fallback: x25519 } },
  ),
});
```

The fallback also does what the Web Cryptography API cannot do, which is
encapsulation with a `seed`, and it goes on where the native one fails.

Without `fallback`, a function rejects where the runtime cannot do what it is
asked. An application which only runs where the native hybrid KEM is may leave
it out, and then bundles nothing but what calls the Web Cryptography API:

```ts ignore
import { createMlKem768X25519Encapsulator } from "@webpqc/hybridkem";

// The Web Cryptography API only: rejects where it does not have the hybrid KEM.
const sender = await createMlKem768X25519Encapsulator(pkR);
```

Minified with esbuild, an application which encapsulates with MLKEM768-X25519 is
3.4 KB without a fallback. It is 31.8 KB with a fallback which has the
TypeScript implementation of ML-KEM-768 (`pq.fallback`), and 33.3 KB with the
one of X25519 as well (`t.fallback`).

The option `forceFallback` makes a function use its fallback always, and the
native one never. It acts on the function which it is given to: the components
of a fallback are told by their own options.

```ts ignore
// Everything in TypeScript.
const sender = await createMlKem768X25519Encapsulator(pkR, {
  fallback: hybridKemEncap(
    createMlKem768Encapsulator,
    createX25519Encapsulator,
    {
      pq: { fallback: mlKem768Encap, forceFallback: true },
      t: { fallback: x25519, forceFallback: true },
    },
  ),
  forceFallback: true,
});
```

Node.js prints an `ExperimentalWarning` for its native MLKEM768-X25519 before
24.23 and 26.12, and for MLKEM768-P256 and MLKEM1024-P384 in every version so
far. A function which is given a `fallback` uses it there, and prints none.

## Contributing

We welcome bug reports, feature requests and pull requests.
