<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/paseto</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/paseto"><img src="https://jsr.io/badges/@webpqc/paseto" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/paseto"><img src="https://img.shields.io/npm/v/@webpqc/paseto?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
PASETO (Platform-Agnostic Security Tokens) for post-quantum cryptography, written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[API reference for main](https://dajiaji.github.io/webpqc/docs/paseto/main/)

</div>

- ✅ [PASETO](https://github.com/paseto-standard/paseto-spec/tree/v1.1.0) v5 and
  v6 with encrypted (`local`) and signed (`public`) tokens.
- ✅ [PASERK](https://github.com/paseto-standard/paserk/tree/v1.1.0) keys bound
  to a version and purpose, footers, implicit assertions and claim validation.
- ✅ Dependency-free TypeScript. Supply ML-DSA for signed tokens.
- ✅ Passes the
  [PASETO and PASERK test vectors](https://github.com/paseto-standard/test-vectors)
  for both versions and the supported key types.

| Version | Encrypted tokens                      | Signed tokens |
| ------- | ------------------------------------- | ------------- |
| v5      | AES-256-CTR, HMAC-SHA384, HKDF-SHA384 | ML-DSA-87     |
| v6      | XChaCha20, BLAKE2b                    | ML-DSA-44     |

> [!WARNING]
> This package is experimental and unaudited. The API may change. `v5.local`
> requires HKDF and AES-CTR, both unavailable on Fastly Compute with
> `@fastly/js-compute` 4.4.2.

## Installation

`@webpqc/paseto` is published on [JSR](https://jsr.io/@webpqc/paseto) and
[npm](https://www.npmjs.com/package/@webpqc/paseto). This ESM-only package
requires Node.js 20 or later. The signed token example also uses
`@webpqc/mldsa`.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/paseto @webpqc/mldsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/paseto @webpqc/mldsa
# Deno:
deno add jsr:@webpqc/paseto jsr:@webpqc/mldsa
```

## Usage

Generate fresh key material for each version and purpose. The package cannot
detect reuse of the same bytes across keys. Never put keys in a footer. Footers
are visible for both token types.

### Encrypted tokens

Keep the PASERK string secret even after destroying the encryptor and decryptor.

```ts
import {
  createV6Decryptor,
  createV6Encryptor,
  encodeV6LocalKey,
} from "@webpqc/paseto";

const key = encodeV6LocalKey(crypto.getRandomValues(new Uint8Array(32)));

const encryptor = await createV6Encryptor(key);
const token = await encryptor.encrypt(new TextEncoder().encode("hello world"));
encryptor.destroy();

const decryptor = await createV6Decryptor(key);
const { payload } = await decryptor.decrypt(token);
decryptor.destroy();
console.log(new TextDecoder().decode(payload)); // "hello world"
```

### Signed tokens

This example uses [`@webpqc/mldsa`](../mldsa/) to sign claims and verify the
signature, issuer, audience and expiration. Anyone can read the payload of a
signed token.

```ts
import {
  createV6Signer,
  createV6Verifier,
  encodeV6PublicKey,
  encodeV6SecretKey,
  signClaims,
  verifyClaims,
} from "@webpqc/paseto";
import {
  createMlDsa44Signer,
  createMlDsa44Verifier,
  deriveMlDsa44KeyPair,
  generateMlDsa44KeyPair,
  mlDsa44KeyGen,
  mlDsa44Sign,
  mlDsa44Verify,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa44KeyPair({ fallback: mlDsa44KeyGen });

const signer = await createV6Signer(
  encodeV6SecretKey(sk),
  (seed) => deriveMlDsa44KeyPair(seed, { fallback: mlDsa44KeyGen }),
  (sk) => createMlDsa44Signer(sk, { fallback: mlDsa44Sign }),
);
const token = await signClaims(
  signer,
  {
    iss: "https://issuer.example",
    sub: "alice",
    aud: "https://app.example",
  },
  { expiresIn: 300 }, // 5 minutes
);
signer.destroy();

const verifier = await createV6Verifier(
  encodeV6PublicKey(pk),
  (pk) => createMlDsa44Verifier(pk, { fallback: mlDsa44Verify }),
);
const { claims } = await verifyClaims(verifier, token, {
  issuer: "https://issuer.example",
  audience: "https://app.example",
});
console.log(claims.sub); // "alice"
```

## Contributing

We welcome bug reports, feature requests and pull requests.
