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
- ✅ Uses the native ML-KEM of the Web Cryptography API, and the TypeScript
  implementation, which an application passes as a fallback, where the runtime
  does not have it.
- ✅ The fastest pure TypeScript/JavaScript ML-KEM implementation available
  (`deno task bench`).
- ✅ Tree-shaking friendly: key generation, encapsulation and decapsulation are
  separated, and an application which passes no fallback bundles nothing of the
  TypeScript implementation: about 3 KB minified for an operation.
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
  mlKem768Decap,
  mlKem768Encap,
  mlKem768KeyGen,
} from "@webpqc/mlkem"; // or "mlkem" (@webpqc/mlkem is recommended)

// A recipient generates a key pair. The private key is a 64-octet seed.
// The functions of ML-KEM-512 and ML-KEM-1024 are also available, and
// deriveMlKem768KeyPair(seed) derives a key pair deterministically.
const [pkR, skR] = await generateMlKem768KeyPair({ fallback: mlKem768KeyGen });

// A sender encapsulates to pkR.
const sender = await createMlKem768Encapsulator(pkR, {
  fallback: mlKem768Encap,
});
const [ct, ssS] = await sender.encap();

// The recipient decapsulates ct with skR.
const recipient = await createMlKem768Decapsulator(skR, {
  fallback: mlKem768Decap,
});
const ssR = await recipient.decap(ct);

// Erase the private key which the decapsulator holds.
recipient.destroy();

// ssS and ssR contain the same bytes
```

### Web Cryptography API and fallbacks

The functions use the native ML-KEM of the runtime
([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)).
Not every runtime has it, nor every parameter set: Firefox and Safari have none
so far, and Chromium and Bun do not have ML-KEM-512. The TypeScript
implementation of this package does there what the option `fallback` is given
for, with the same results:

| Functions                                                | `fallback` (of ML-KEM-768) |
| -------------------------------------------------------- | -------------------------- |
| `generateMlKem*KeyPair`, `deriveMlKem*KeyPair`           | `mlKem768KeyGen`           |
| `createMlKem*Encapsulator`                               | `mlKem768Encap`            |
| `createMlKem*Decapsulator`, `generateMlKem*Decapsulator` | `mlKem768Decap`            |

The fallback also does what the Web Cryptography API cannot do: encapsulation
with a `seed`, and decapsulation with a private key in the expanded form. And it
goes on where the native one fails.

Without `fallback`, a function rejects where the runtime cannot do what it is
asked. An application which only runs where the native ML-KEM is, e.g. on a
server, may leave it out, and then bundles nothing of the TypeScript
implementation:

```ts
// The Web Cryptography API only: rejects where it does not have ML-KEM-768.
const sender = await createMlKem768Encapsulator(pk);
```

Minified with esbuild, an application which encapsulates with ML-KEM-768 is 3.4
KB without the fallback and 17.5 KB with it, and one which generates a key pair,
encapsulates and decapsulates is 5.6 KB and 23.8 KB.

The option `forceFallback` makes a function use the fallback always, and the Web
Cryptography API never:

```ts
const sender = await createMlKem768Encapsulator(pk, {
  fallback: mlKem768Encap,
  forceFallback: true,
});
```

The native one is not always faster: on Node.js 26.14 and Deno 2.9.8 the
TypeScript implementation is, on Bun 1.4.5 the native one is.

Node.js prints an `ExperimentalWarning` for its native ML-KEM before 24.23 and
26.12, and for ML-KEM-512 in every version so far. A function which is given a
`fallback` uses it there, and prints none.

### Ephemeral key pairs

`generateMlKem*Decapsulator` generates a key pair for one exchange, and resolves
to the public key and a decapsulator which already holds the private key.

```ts
const [pk, recipient] = await generateMlKem768Decapsulator({
  fallback: mlKem768Decap,
});
```

If the native ML-KEM of the runtime generates the key pair, the private key
stays there and cannot be exported: it is never in the memory of JavaScript.
`decap` then rejects if the native one fails, as there is no key to fall back
with.

### Private key formats

The private key is the 64-octet seed of FIPS 203 (`d || z`), which the Web
Cryptography API also uses (`raw-seed`). `createMlKem*Decapsulator` also accepts
a decapsulation key of FIPS 203, which `expandMlKem*PrivateKey` converts a seed
to, with the option `fallback`: the Web Cryptography API takes a seed only.

```ts
const expanded = await expandMlKem768PrivateKey(sk); // 2400 octets
const recipient = await createMlKem768Decapsulator(expanded, {
  fallback: mlKem768Decap,
});
```

`expandMlKem*PrivateKey` is the TypeScript implementation on every runtime.

### Migrating from v3

v4 removes `createMlKem512()`, `createMlKem768()` and `createMlKem1024()`, the
classes `MlKem512`, `MlKem768` and `MlKem1024`, and the type `MlKemInterface`,
which took the keys in every call and were deprecated since v3.1.0. Key
generation, encapsulation and decapsulation are now all asynchronous. The
functions of v4 give the same public keys, ciphertexts and shared secrets:

| Removed (`ctx = await createMlKem768()`) | v4                                                                                                                |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `ctx.generateKeyPair()`                  | `await generateMlKem768KeyPair({ fallback: mlKem768KeyGen })`                                                     |
| `ctx.deriveKeyPair(seed)`                | `await deriveMlKem768KeyPair(seed, { fallback: mlKem768KeyGen })`                                                 |
| `ctx.encap(pk)`                          | `sender = await createMlKem768Encapsulator(pk, { fallback: mlKem768Encap })`, then `await sender.encap()`         |
| `ctx.encap(pk, seed)`                    | `await sender.encap({ seed })`, with the same `sender`                                                            |
| `ctx.decap(ct, sk)`                      | `recipient = await createMlKem768Decapsulator(sk, { fallback: mlKem768Decap })`, then `await recipient.decap(ct)` |

- The private key of a key pair is the 64-octet seed, not the decapsulation key
  of FIPS 203 which the removed API returned. `createMlKem*Decapsulator` takes
  both, so the private keys of the removed API still work, with the option
  `fallback`, and `expandMlKem*PrivateKey` gives such a key from a seed.
- An encapsulator and a decapsulator hold their key, decoded once. Create them
  once for a key and use them for any number of operations, and call
  `recipient.destroy()` when the decapsulator is no longer needed.
- The removed API never used the Web Cryptography API. Add `forceFallback: true`
  to do the same.

The option `useWebCrypto` of v3.1 and v3.2 is removed too, and a call which has
it rejects:

| v3.1 and v3.2                     | v4                                                                                                          |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| no option, `useWebCrypto: "auto"` | `fallback`                                                                                                  |
| `useWebCrypto: false`             | `fallback` and `forceFallback: true`                                                                        |
| `useWebCrypto: true`              | No exact equivalent: `fallback` to run on every runtime, or no option to use the Web Cryptography API only. |

With `fallback`, the Web Cryptography API is not used where Node.js prints an
`ExperimentalWarning` for it, as with `"auto"`. Without `fallback` it is used
there, as with `true`, but a function then rejects what the Web Cryptography API
cannot do, which `useWebCrypto: true` left to the TypeScript implementation: a
parameter set which the runtime does not have, `encap()` with a `seed`, and a
private key in the expanded form.

See the [documentation](https://dajiaji.github.io/webpqc/docs/main/) for the
details of the API.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
