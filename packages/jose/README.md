<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/jose</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/jose"><img src="https://jsr.io/badges/@webpqc/jose" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/jose"><img src="https://img.shields.io/npm/v/@webpqc/jose?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
JOSE (JSON Object Signing and Encryption) for post-quantum cryptography, written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[API reference for main](https://dajiaji.github.io/webpqc/docs/jose/main/)

</div>

- ✅ Import and export ML-DSA, ML-KEM and SLH-DSA keys as AKP
  [JWKs](https://www.rfc-editor.org/rfc/rfc9964.html) and compute
  [JWK thumbprints](https://www.rfc-editor.org/rfc/rfc7638.html).
- ✅ Sign and verify [compact JWSs](https://www.rfc-editor.org/rfc/rfc7515.html)
  and [JWTs](https://www.rfc-editor.org/rfc/rfc7519.html) with ML-DSA or
  SLH-DSA-SHAKE. JWT verification also checks registered claims.
- ✅ Dependency-free TypeScript. Bring your own signer and verifier.
- ✅ Reproduces the JWKs, thumbprints and signatures in
  [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).

> [!WARNING]
> This package is experimental and unaudited. The API may change. The JOSE
> algorithm names for ML-KEM and SLH-DSA may change.

## Installation

`@webpqc/jose` is published on [JSR](https://jsr.io/@webpqc/jose) and
[npm](https://www.npmjs.com/package/@webpqc/jose). This ESM-only package
requires Node.js 20 or later. The example also uses `@webpqc/mldsa`.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/jose @webpqc/mldsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/jose @webpqc/mldsa
# Deno:
deno add jsr:@webpqc/jose jsr:@webpqc/mldsa
```

## Usage

Sign a JWT with ML-DSA-65 and verify it with a trusted public key. Only use
claims after verification succeeds.

```ts
import { signJwt, verifyJwt } from "@webpqc/jose";
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });
const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
const jwt = await signJwt(
  signer,
  {
    iss: "https://issuer.example",
    sub: "alice",
    aud: "https://app.example",
    exp: Math.floor(Date.now() / 1000) + 300,
  },
  { header: { typ: "JWT" } },
);
signer.destroy();

const verifier = await createMlDsa65Verifier(pk, { fallback: mlDsa65Verify });
const { claims } = await verifyJwt(verifier, jwt, {
  typ: "JWT",
  issuer: "https://issuer.example",
  audience: "https://app.example",
  requiredClaims: ["exp", "sub"],
});
console.log(claims.sub); // "alice"
```

### Security considerations

- When you pass an `@webpqc/fndsa` signer directly to `signJws` or `signJwt`,
  treat the resulting round 3 Falcon signatures as incompatible with FIPS 206.
- Use `verifyJwt` to validate JWT claims. `verifyJws` checks the signature but
  leaves the payload uninterpreted.
- A JWT without `exp` is accepted by default. The example includes `exp` in
  `requiredClaims` to reject tokens without an expiration time.
- Treat an unverified header as untrusted. Check that `kid` is a string and use
  it only to look up trusted keys in a `Map`. Never accept a key or algorithm
  chosen by the token.
- When importing a private JWK, use `importKeyPairJwk` to check that `pub`
  matches `priv`. `importPrivateJwk` skips this check.

Check that your cookies or HTTP headers can accommodate the signature size.

## Contributing

We welcome bug reports, feature requests and pull requests.
