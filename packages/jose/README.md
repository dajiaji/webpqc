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

[Documentation for main](https://dajiaji.github.io/webpqc/docs/jose/main/)

</div>

- ✅ JWK: the keys of ML-DSA, ML-KEM and SLH-DSA as JWKs of the key type "AKP"
  ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)), and their JWK
  Thumbprints ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html)),
  compatible with the Web Cryptography API.
- ✅ JWS: the JWS Compact Serialization
  ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html)) with ML-DSA or
  SLH-DSA, signed and verified by the signers and the verifiers of
  [`@webpqc/mldsa`](../mldsa/) and [`@webpqc/slhdsa`](../slhdsa/) as they are.
- ✅ Written in TypeScript, with no dependencies, not even on the packages of
  the algorithms: it takes keys as octets, and is given what signs and verifies.
- ✅ Tree-shaking friendly: 0.6 to 1.6 KB gzipped for one function. See
  [Bundle size](#bundle-size).
- ✅ Strict: a JWK or a JWS is accepted only for the given algorithm, with keys
  of its sizes, in the one base64url encoding of its octets.
- ✅ Reproduces the JWKs, JWK Thumbprints and JWSs of the examples of RFC 9964.

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited. Only JWK and JWS are implemented so far.

## Installation

`@webpqc/jose` is published on [JSR](https://jsr.io/@webpqc/jose) and
[npm](https://www.npmjs.com/package/@webpqc/jose). It is an ESM-only package,
and requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/jose
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/jose
# Deno:
deno add jsr:@webpqc/jose
```

## Usage

### JWK

The functions take an algorithm, such as `ML_DSA_65`, and the keys as
`Uint8Array`s of [`@webpqc/mldsa`](../mldsa/), [`@webpqc/mlkem`](../mlkem/) and
[`@webpqc/slhdsa`](../slhdsa/).

```ts
import {
  calculateJwkThumbprint,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  ML_DSA_65,
} from "@webpqc/jose";
import { generateMlDsa65KeyPair } from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair();

// { kty: "AKP", alg: "ML-DSA-65", pub: "...", priv: "..." }
const privateJwk = exportPrivateJwk(ML_DSA_65, pk, sk);
// { kty: "AKP", alg: "ML-DSA-65", pub: "...", kid: "..." }
const publicJwk = {
  ...exportPublicJwk(ML_DSA_65, pk),
  kid: await calculateJwkThumbprint(ML_DSA_65, pk),
};

const seed = importPrivateJwk(ML_DSA_65, privateJwk); // the private key alone
const publicKey = importPublicJwk(ML_DSA_65, publicJwk);
```

`importKeyPairJwk` gives both keys, once the function of the algorithm which
derives a key pair has told that they are one. `checkJwkUsage` checks "use" and
"key_ops", which the other functions do not.

```ts
import {
  checkJwkUsage,
  exportPrivateJwk,
  importKeyPairJwk,
  ML_DSA_65,
} from "@webpqc/jose";
import { deriveMlDsa65KeyPair, generateMlDsa65KeyPair } from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair();
const jwk = { ...exportPrivateJwk(ML_DSA_65, pk, sk), key_ops: ["sign"] };

// Throw JoseError if the JWK is not for signing, or "pub" is not the public
// key of "priv".
checkJwkUsage(jwk, { use: "sig", keyOps: ["sign"] });
const [publicKey, privateKey] = await importKeyPairJwk(
  ML_DSA_65,
  jwk,
  deriveMlDsa65KeyPair,
);
```

### JWS

The functions take a signer or a verifier of `@webpqc/mldsa` or
`@webpqc/slhdsa`, whose `alg` is "alg" of the JWS.

```ts
import { decodeJwsHeader, signJws, verifyJws } from "@webpqc/jose";
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair();

const signer = await createMlDsa65Signer(sk);
const jws = await signJws(signer, new TextEncoder().encode("hello world"), {
  header: { typ: "JWT", kid: "my-key" },
});
signer.destroy();

// The header, not verified yet, names the key.
const { kid } = decodeJwsHeader(jws);

const verifier = await createMlDsa65Verifier(pk);
const { header, payload } = await verifyJws(verifier, jws, {
  typ: "JWT", // "typ" has to be "JWT" or "application/jwt"
  maxLength: 65536, // rather than 1 MiB by default
});
// header: { alg: "ML-DSA-65", typ: "JWT", kid: "my-key" }
```

`verifyJws` throws `JoseError` for a JWS which is not of the algorithm of the
verifier, or whose signature is not valid.

Anything with `alg` and `sign(msg)` signs, and anything with `alg` and
`verify(sig, msg)` verifies, e.g. a key of the Web Cryptography API:

```ts
import type { JwsSigner } from "@webpqc/jose";

const signerOf = (privateKey: CryptoKey): JwsSigner => ({
  alg: "ML-DSA-65",
  sign: async (msg) =>
    new Uint8Array(
      await crypto.subtle.sign("ML-DSA-65", privateKey, msg as BufferSource),
    ),
});
```

`@webpqc/jose/jwk` and `@webpqc/jose/jws` export the same functions, for a
runtime which runs the package without bundling it.

## Bundle size

An application bundles only the functions and the algorithms which it names: the
algorithms are constants passed to the functions, what reads and what writes are
separate modules, and no module runs code when it is loaded. Sizes with
`ML_DSA_65`, bundled by esbuild (`--bundle --format=esm --minify`) and
compressed with `gzip -9`, in bytes:

| Application uses                                     | Minified | Gzipped |
| ---------------------------------------------------- | -------- | ------- |
| `importPublicJwk`                                    | 1,702    | 886     |
| `exportPublicJwk`                                    | 1,309    | 758     |
| `checkJwkUsage`                                      | 1,143    | 556     |
| `signJws`                                            | 1,794    | 949     |
| `verifyJws`                                          | 3,376    | 1,575   |
| `decodeJwsHeader`, `importPublicJwk` and `verifyJws` | 4,512    | 1,935   |
| the whole package                                    | 9,029    | 3,334   |

The [test](./test/treeshake/) fails if a bundle has a part of the package which
the application does not use.

## Security considerations

- **Do not trust the header of a JWS which is not verified.** Use its "kid" only
  to choose among the application's own keys, never take a key from it ("jwk",
  "jku", "x5u", "x5c"), and take the algorithm from the verifier, not "alg".
- **Look up a key by "kid" in a `Map`, not a plain object**, where `"__proto__"`
  would find `Object.prototype`. Check that it is a string first.
- **Give `typ` to `verifyJws` where a key signs JWSs of more than one kind**
  ([RFC 8725, Section 3.11](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.11)).
- **The claims of a JWT are not validated**: check "exp", "nbf", "iss", "aud",
  etc. of the payload.
- **`importPublicJwk` checks only the size of a public key.** The packages of
  the algorithms validate it where the algorithm defines how (e.g. the modulus
  check of `@webpqc/mlkem`).
- **`importPrivateJwk` does not check that "pub" is the public key of "priv"**:
  use `importKeyPairJwk`.
- **"use" and "key_ops" are not checked** unless `checkJwkUsage` is called.
- **A JWS is read up to 1 MiB, and its header up to 64 KiB.** Lower the limits
  with `maxLength` and `maxHeaderLength` where possible.

## Limitations

- Only JWK and JWS are implemented. JWE is not planned.
- Only the JWS Compact Serialization: not the JWS JSON Serialization, a detached
  or unencoded (RFC 7797) payload, nor "crit".
- Only the key type "AKP".
- Of SLH-DSA, only the parameter sets with SHAKE. Only SLH-DSA-SHAKE-128s has a
  specification of its JWSs
  ([draft-ietf-cose-sphincs-plus](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/)).
- The "alg" values of ML-KEM and SLH-DSA are the names of the Web Cryptography
  API and are not registered for JOSE yet: they, and constants such as
  `ML_KEM_768`, may change before 1.0.0. Only the ML-DSA ones are registered
  (RFC 9964).

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
