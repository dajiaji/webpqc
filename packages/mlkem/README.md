<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center"> @webpqc/mlkem</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/mlkem"><img src="https://jsr.io/badges/@webpqc/mlkem" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/mlkem"><img src="https://img.shields.io/npm/v/@webpqc/mlkem?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
<a href="https://codecov.io/gh/dajiaji/webpqc">
  <img src="https://codecov.io/gh/dajiaji/webpqc/branch/main/graph/badge.svg?token=7I7JGKDDJ2" alt="codecov" />
</a>
</div>

<div align="center">
An ML-KEM (NIST FIPS 203) and CRYSTALS-KYBER implementation written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[Documentation for main](https://dajiaji.github.io/webpqc/docs/main/)

</div>

- ✅ ML-KEM ([NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)):
  ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
- ✅ Written in TypeScript, with no dependencies. Runs on browsers, Node.js,
  Deno, Cloudflare Workers, Bun, etc.
- ✅ Uses the native ML-KEM of the Web Cryptography API when the runtime has it,
  and falls back to the TypeScript implementation otherwise.
- ✅ The fastest pure TypeScript/JavaScript ML-KEM implementation available
  (`deno task bench`).
- ✅ Tree-shaking friendly: key generation, encapsulation and decapsulation are
  separated.
- ✅ Deterministic key generation, constant-time ciphertext validation, and a
  fix for [KyberSlash](https://kyberslash.cr.yp.to/index.html).
- ✅ Passed all the tests published by
  [post-quantum-cryptography/KAT](https://github.com/post-quantum-cryptography/KAT/tree/main/MLKEM),
  [C2SP/CCTV](https://github.com/C2SP/CCTV/tree/main/ML-KEM) and
  [pq-crystals/kyber](https://github.com/pq-crystals/kyber).

Based on
[antontutoveanu/crystals-kyber-javascript](https://github.com/antontutoveanu/crystals-kyber-javascript).

## Installation

`@webpqc/mlkem` is published on [JSR](https://jsr.io/@webpqc/mlkem) and
[npm](https://www.npmjs.com/package/@webpqc/mlkem). It is an ESM-only package,
and requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/mlkem # or mlkem (@webpqc/mlkem is recommended)
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/mlkem
# Deno:
deno add jsr:@webpqc/mlkem
```

In browsers, import it from a CDN such as
`https://esm.sh/@webpqc/mlkem@<SEMVER>`.

The same code is, or was, also published under other names:

| Package             | Registry                                                                                | Status                                                      |
| ------------------- | --------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| `@webpqc/mlkem`     | [JSR](https://jsr.io/@webpqc/mlkem), [npm](https://www.npmjs.com/package/@webpqc/mlkem) | Recommended.                                                |
| `mlkem`             | [npm](https://www.npmjs.com/package/mlkem)                                              | Maintained: the same content as `@webpqc/mlkem`.            |
| `crystals-kyber-js` | [npm](https://www.npmjs.com/package/crystals-kyber-js)                                  | Archived at `3.2.0`. ML-KEM since v2: v1 is CRYSTALS-KYBER. |
| `@dajiaji/mlkem`    | [JSR](https://jsr.io/@dajiaji/mlkem)                                                    | Archived: `3.0.0` is the last version.                      |

## Usage

```ts
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from "@webpqc/mlkem"; // or "mlkem" (@webpqc/mlkem is recommended)

// A recipient generates a key pair. The private key is a 64-octet seed.
// The functions of ML-KEM-512 and ML-KEM-1024 are also available, and
// deriveMlKem768KeyPair(seed) derives a key pair deterministically.
const [pkR, skR] = await generateMlKem768KeyPair();

// A sender encapsulates to pkR.
const sender = await createMlKem768Encapsulator(pkR);
const [ct, ssS] = await sender.encap();

// The recipient decapsulates ct with skR.
const recipient = await createMlKem768Decapsulator(skR);
const ssR = await recipient.decap(ct);

// Erase the private key which the decapsulator holds.
recipient.destroy();

// ssS and ssR contain the same bytes
```

### Ephemeral key pairs

`generateMlKem*Decapsulator` generates a key pair for one exchange, and resolves
to the public key and a decapsulator which already holds the private key.

```ts
const [pk, recipient] = await generateMlKem768Decapsulator();
```

If the native ML-KEM of the runtime generates the key pair (see
[Web Cryptography API](#web-cryptography-api)), the private key stays there and
cannot be exported: it is never in the memory of JavaScript. `decap` then
rejects if the native one fails, as there is no key to fall back with.

### Private key formats

The private key is the 64-octet seed of FIPS 203 (`d || z`), which the Web
Cryptography API also uses (`raw-seed`). `createMlKem*Decapsulator` also accepts
a decapsulation key of FIPS 203, which `expandMlKem*PrivateKey` converts a seed
to.

```ts
const expanded = await expandMlKem768PrivateKey(sk); // 2400 octets
```

### Web Cryptography API

Key generation (`generateMlKem*KeyPair` and `generateMlKem*Decapsulator`), an
encapsulator and a decapsulator delegate to the native ML-KEM of the runtime
([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/))
if it has one, with the same results. The option `useWebCrypto` controls it:

| `useWebCrypto`     | Delegates                                                                    |
| ------------------ | ---------------------------------------------------------------------------- |
| `"auto"` (default) | If the runtime has the native ML-KEM, except where Node.js prints a warning. |
| `true`             | If the runtime has the native ML-KEM, also there.                            |
| `false`            | Never.                                                                       |

```ts
const [pk, sk] = await generateMlKem768KeyPair({ useWebCrypto: false });
const sender = await createMlKem768Encapsulator(pk, { useWebCrypto: false });
```

Node.js prints an `ExperimentalWarning` for its native ML-KEM before 24.23 and
26.12, and for ML-KEM-512 in every version so far. The TypeScript implementation
is also used for what is not delegated: `deriveMlKem*KeyPair` and
`expandMlKem*PrivateKey`, a decapsulation key of FIPS 203, encapsulation with a
`seed`, and a parameter set which the runtime does not have. The native one is
not always faster: on Node.js 26.14 and Deno 2.9.8 the TypeScript implementation
is, on Bun 1.4.5 the native one is.

### Deprecated API

`createMlKem512()`, `createMlKem768()` and `createMlKem1024()`, and the classes
`MlKem512`, `MlKem768` and `MlKem1024`, are deprecated since v3.1.0 and will be
removed in v4. The functions above give the same public keys, ciphertexts and
shared secrets, and `createMlKem*Decapsulator` accepts the private keys of the
deprecated API.

```ts
// DEPRECATED
const ctx = await createMlKem768();
const [pkR, skR] = ctx.generateKeyPair();
const [ct, ssS] = ctx.encap(pkR);
const ssR = ctx.decap(ct, skR);
```

See the [documentation](https://dajiaji.github.io/webpqc/docs/main/) for the
details of the API.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
