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
  Thumbprints ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html)).
- ✅ JWS: JWSs in the JWS Compact Serialization
  ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html)) which are signed
  with ML-DSA (RFC 9964) or SLH-DSA. The signers and the verifiers of
  [`@webpqc/mldsa`](../mldsa/) and [`@webpqc/slhdsa`](../slhdsa/) sign and
  verify them as they are.
- ✅ The JWKs which the Web Cryptography API imports and exports
  ([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)):
  tested against the runtimes which have the algorithms.
- ✅ Written in TypeScript, with no dependencies. It takes and gives the keys as
  octets, and it is given what signs and what verifies, so it does not depend on
  the packages which implement the algorithms either.
- ✅ Tree-shaking friendly: an application bundles only what it uses, which is
  1.3 to 1.7 KB (0.8 to 0.9 KB gzipped) to read a JWK or to write one, 1.8 KB
  (0.9 KB gzipped) to sign a JWS, and 3.4 KB (1.6 KB gzipped) to verify one. See
  [Bundle size](#bundle-size).
- ✅ Strict: a JWK is accepted only for the algorithm which is given, with keys
  of its sizes, and a JWS only for the algorithm of the verifier, each in the
  one base64url encoding which its octets have.
- ✅ Passed the examples of RFC 9964: it gives their JWKs, their JWK Thumbprints
  and their JWSs, octet for octet.

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited. Only JWK and JWS are implemented so far: see
> [Limitations](#limitations).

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
`Uint8Array`s, which are the keys of [`@webpqc/mldsa`](../mldsa/),
[`@webpqc/mlkem`](../mlkem/) and [`@webpqc/slhdsa`](../slhdsa/).

```ts
import {
  calculateJwkThumbprint,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  ML_DSA_65,
} from "@webpqc/jose";
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
} from "@webpqc/mldsa";

// Generate a key pair with @webpqc/mldsa. The private key is a 32-octet seed.
const [pk, sk] = await generateMlDsa65KeyPair();

// The key pair as a JWK, to store it:
// { kty: "AKP", alg: "ML-DSA-65", pub: "...", priv: "..." }
const privateJwk = exportPrivateJwk(ML_DSA_65, pk, sk);

// The public key as a JWK, to publish it, with its JWK Thumbprint as "kid":
// { kty: "AKP", alg: "ML-DSA-65", pub: "...", kid: "..." }
const publicJwk = {
  ...exportPublicJwk(ML_DSA_65, pk),
  kid: await calculateJwkThumbprint(ML_DSA_65, pk),
};

// A signer takes the private key out of the JWK of the key pair.
const seed = importPrivateJwk(ML_DSA_65, privateJwk);
const signer = await createMlDsa65Signer(seed);
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
signer.destroy();

// A verifier takes the public key out of the JWK of the public key.
const verifier = await createMlDsa65Verifier(
  importPublicJwk(ML_DSA_65, publicJwk),
);
const ok = await verifier.verify(sig, msg);
// ok === true
```

`importPrivateJwk` gives the private key alone, as only the algorithm can tell
that "pub" is its public key. `importKeyPairJwk` gives both, once the function
of the algorithm which derives a key pair has told that they are one.
`checkJwkUsage` checks "use" and "key_ops" of a JWK, which the functions above
do not. Each is a function of its own, which an application which does not use
it does not bundle.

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

// Throws JoseError if the JWK is not for signing: "use" other than "sig", or
// "key_ops" without "sign". A JWK which has neither is taken.
checkJwkUsage(jwk, { use: "sig", keyOps: ["sign"] });

// Throws JoseError if "pub" is not the public key of "priv".
const [publicKey, privateKey] = await importKeyPairJwk(
  ML_DSA_65,
  jwk,
  deriveMlDsa65KeyPair,
);
```

The same is exported by `@webpqc/jose/jwk`, which loads nothing but the modules
for JWK on a runtime which runs the package without bundling it.

### JWS

The functions take what signs or verifies with the key: a signer or a verifier
of `@webpqc/mldsa` or `@webpqc/slhdsa`, as it is. It has the name of its
algorithm as `alg`, which is "alg" of the JWS.

```ts
import {
  calculateJwkThumbprint,
  decodeJwsHeader,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  ML_DSA_65,
  signJws,
  verifyJws,
} from "@webpqc/jose";
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair();
const kid = await calculateJwkThumbprint(ML_DSA_65, pk);
const privateJwk = exportPrivateJwk(ML_DSA_65, pk, sk);
const publicJwk = { ...exportPublicJwk(ML_DSA_65, pk), kid };

// Sign a payload with the private key of the JWK. The header of the JWS has
// "alg" of the signer, and what the option `header` has: here, "kid".
const signer = await createMlDsa65Signer(
  importPrivateJwk(ML_DSA_65, privateJwk),
);
// signer.alg === "ML-DSA-65"
const jws = await signJws(signer, new TextEncoder().encode("hello world"), {
  header: { kid },
});
signer.destroy();
// "eyJhbGciOiJNTC1EU0EtNjUiLCJraWQiOi...In0.aGVsbG8gd29ybGQ.<signature>"

// The header names the key, before the JWS is verified.
const unverified = decodeJwsHeader(jws);
// unverified.kid === kid

// Verify the JWS with the public key of the JWK. It has to be a JWS of the
// algorithm of the verifier.
const verifier = await createMlDsa65Verifier(
  importPublicJwk(ML_DSA_65, publicJwk),
);
const { header, payload } = await verifyJws(verifier, jws);
// header: { alg: "ML-DSA-65", kid: "..." }
// new TextDecoder().decode(payload) === "hello world"
```

`verifyJws` throws `JoseError` for a JWS which is not one of the algorithm of
the verifier, or whose signature is not valid. Its options check "typ" of the
header, and limit the length of what it reads:

```ts
import { type JwsVerifier, verifyJws } from "@webpqc/jose";

async function verifyJwt(verifier: JwsVerifier, jws: string) {
  return await verifyJws(verifier, jws, {
    // "typ" has to be "JWT", or "application/jwt", whatever the case.
    typ: "JWT",
    // At most 64 KiB, rather than 1 MiB by default.
    maxLength: 65536,
  });
}
```

The same is exported by `@webpqc/jose/jws`.

What signs is anything which has `alg` and `sign(msg)`, and what verifies is
anything which has `alg` and `verify(sig, msg)`: for example, the keys of the
Web Cryptography API of a runtime which has the algorithm.

```ts
import type { JwsSigner, JwsVerifier } from "@webpqc/jose";

const signerOf = (privateKey: CryptoKey): JwsSigner => ({
  alg: "ML-DSA-65",
  sign: async (msg) =>
    new Uint8Array(
      await crypto.subtle.sign("ML-DSA-65", privateKey, msg as BufferSource),
    ),
});

const verifierOf = (publicKey: CryptoKey): JwsVerifier => ({
  alg: "ML-DSA-65",
  verify: (sig, msg) =>
    crypto.subtle.verify(
      "ML-DSA-65",
      publicKey,
      sig as BufferSource,
      msg as BufferSource,
    ),
});
```

`alg` is required: a JWS without "alg" is neither made nor accepted. The signers
and the verifiers of `@webpqc/mldsa` and `@webpqc/slhdsa` have it since the
versions after 0.1.0.

## Bundle size

An application bundles only the functions and the algorithms which it names. The
sizes of an application which uses one function, with `ML_DSA_65` where it takes
an algorithm, bundled and minified with esbuild
(`--bundle --format=esm --minify`), and then compressed with `gzip -9`:

| Application uses                                     | Minified (bytes) | Gzipped (bytes) |
| ---------------------------------------------------- | ---------------- | --------------- |
| `importPublicJwk`                                    | 1,702            | 886             |
| `importPrivateJwk`                                   | 1,689            | 878             |
| `importKeyPairJwk`                                   | 2,323            | 1,163           |
| `checkJwkUsage`                                      | 1,143            | 556             |
| `exportPublicJwk`                                    | 1,309            | 758             |
| `exportPrivateJwk`                                   | 1,351            | 780             |
| `calculateJwkThumbprint`                             | 1,662            | 929             |
| `signJws`                                            | 1,794            | 949             |
| `verifyJws`                                          | 3,376            | 1,575           |
| `decodeJwsHeader`                                    | 2,196            | 1,116           |
| `importPrivateJwk` and `signJws`                     | 3,304            | 1,520           |
| `decodeJwsHeader`, `importPublicJwk` and `verifyJws` | 4,512            | 1,935           |
| an algorithm alone (`ML_KEM_768`)                    | 75               | 102             |
| the whole package                                    | 9,029            | 3,334           |
| nothing of it                                        | 0                | -               |

It is so because:

- The algorithms are constants which the functions are given, and the package
  has neither a table of them nor a function which chooses one by its name.
- What signs and what verifies are given as well, with the names of their
  algorithms: the package has no algorithm in it, and the functions for JWS
  bundle not even a constant of one.
- The modules have nothing but function declarations, literals and a class:
  nothing runs when a module is loaded, so a bundler does not have to prove that
  it can drop it. A package which is imported for nothing leaves nothing.
- What reads a JWK or a JWS and what writes one are separate modules, down to
  the base64url decoder and encoder. What reads both shares what decodes, as the
  application which verifies a JWS with the key of a JWK above.

The [test](./test/treeshake/) bundles the applications above, and fails if a
bundle has a part of the package or an algorithm which the application does not
use.

## Security considerations

- **The header of a JWS which is not verified is not to be trusted.**
  `decodeJwsHeader` gives what the one who made the JWS put in it. Use "kid" of
  it only to choose a key out of the keys which the application has, and never
  take a key from the header: neither "jwk", nor what "jku", "x5u" or "x5c"
  point to. The algorithm is the one of the verifier which the application makes
  for the key, whatever "alg" of the header is.
- **Look up a key by "kid" in a `Map`, not in a plain object.** "kid" is any
  string, such as `"__proto__"` or `"constructor"`, which `keys[kid]` would find
  in `Object.prototype` of a plain object. Check that it is a string first.
- **Give `typ` to `verifyJws` where a key signs JWSs of more than one kind**, so
  that one of another kind is not taken for one of this kind (explicit typing,
  [RFC 8725, Section 3.11](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.11)).
  It is not checked by default, as "typ" is optional (RFC 7515).
- **The claims of a JWT are not validated**: check "exp", "nbf", "iss", "aud"
  and the others of the payload which `verifyJws` gives.
- **`importPublicJwk` does not validate the public key itself**, only its size.
  The packages of the algorithms do, where the algorithm defines how: e.g. the
  encapsulator of `@webpqc/mlkem` checks the modulus of the encapsulation key
  (FIPS 203, Section 7.2).
- **`importPrivateJwk` does not tell that "pub" is the public key of "priv"**,
  and does not give it: derive the public key from the private key, or use
  `importKeyPairJwk`.
- **"use" and "key_ops" are not checked** unless `checkJwkUsage` is called.
- **A JWS is read only up to a limit**: 1 MiB, and 64 KiB of its header, by
  default. Lower them with the options `maxLength` and `maxHeaderLength` where
  the JWSs of the application are smaller.

## Limitations

- Only JWK and JWS are implemented so far. JWE is not planned.
- Of JWS, only the JWS Compact Serialization is supported: not the JWS JSON
  Serialization, a detached payload, a payload which is not encoded (RFC 7797),
  nor a header with "crit". The claims of a JWT are not validated.
- Only the key type "AKP" is supported.
- Of SLH-DSA, the package has the constants of the parameter sets with SHAKE,
  which are the ones `@webpqc/slhdsa` implements. Only SLH-DSA-SHAKE-128s of
  them has a specification of its JWSs
  ([draft-ietf-cose-sphincs-plus](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/)).
- The values of "alg" of ML-KEM and SLH-DSA are the names of
  [Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/).
  They are not registered for JOSE yet, so their JWKs and JWSs are experimental:
  the values, and the constants such as `ML_KEM_768`, may change in any version
  before 1.0.0, as the registration tells. Only the ones of ML-DSA are
  registered (RFC 9964).

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
