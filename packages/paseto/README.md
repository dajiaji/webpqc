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

[Documentation for main](https://dajiaji.github.io/webpqc/docs/paseto/main/)

</div>

- ✅ PASETO Version 5 and Version 6, the post-quantum versions of the
  [specification of PASETO](https://github.com/paseto-standard/paseto-spec/tree/v1.1.0)
  (v1.1.0), each with both purposes:

  | Version | "local" (encrypted)                   | "public" (signed) |
  | ------- | ------------------------------------- | ----------------- |
  | v5      | AES-256-CTR, HMAC-SHA384, HKDF-SHA384 | ML-DSA-87         |
  | v6      | XChaCha20, BLAKE2b                    | ML-DSA-44         |

- ✅ Footers, implicit assertions, and the registered claims, which are checked:
  "exp", "nbf", "iat", "iss", "sub", "aud" and "jti".
- ✅ Written in TypeScript, with no dependencies, not even on a package of
  ML-DSA: it is given what signs and verifies, e.g. the functions of
  [`@webpqc/mldsa`](../mldsa/) as they are, or the Web Cryptography API.
- ✅ Tree-shaking friendly: 1.5 to 3.0 KB gzipped for one role of one version.
  See [Bundle size](#bundle-size).
- ✅ Keys which tell what they are for: a key is a
  [PASERK](https://github.com/paseto-standard/paserk/tree/v1.1.0) of the type
  `local`, `secret` or `public`, e.g. `"k6.local.…"`, and nothing else is taken
  for one: neither octets alone, nor the key of another version or of another
  purpose.
- ✅ Strict: a token is accepted only for the version and the purpose of what
  reads it, in the one base64url encoding of its octets.
- ✅ Passes the
  [test vectors of PASETO](https://github.com/paseto-standard/test-vectors) for
  Version 5 and Version 6, and reproduces their tokens, and the ones of PASERK
  for the types `local`, `secret` and `public` of `k5` and `k6`.

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited.

## Installation

`@webpqc/paseto` is published on [JSR](https://jsr.io/@webpqc/paseto) and
[npm](https://www.npmjs.com/package/@webpqc/paseto). It is an ESM-only package,
and requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/paseto
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/paseto
# Deno:
deno add jsr:@webpqc/paseto
```

## Usage

A key is given once, to what is created for one version and one purpose: an
encryptor, a decryptor, a signer or a verifier. It makes or reads the tokens of
that version and that purpose only, so that no token chooses its algorithm.

### Keys

A key is a string which tells what it is for: a
[PASERK](https://github.com/paseto-standard/paserk/tree/v1.1.0), which is the
version, the type, and the octets of the key in base64url. Make one out of the
octets once, and keep the key as it.

| Key             | Octets                                    | Made by             | Taken by                                 |
| --------------- | ----------------------------------------- | ------------------- | ---------------------------------------- |
| `"k6.local.…"`  | 32 random octets                          | `encodeV6LocalKey`  | `createV6Encryptor`, `createV6Decryptor` |
| `"k6.secret.…"` | The seed of ML-DSA-44 (32 octets)         | `encodeV6SecretKey` | `createV6Signer`                         |
| `"k6.public.…"` | The public key of ML-DSA-44 (1312 octets) | `encodeV6PublicKey` | `createV6Verifier`                       |
| `"k5.local.…"`  | 32 random octets                          | `encodeV5LocalKey`  | `createV5Encryptor`, `createV5Decryptor` |
| `"k5.secret.…"` | The seed of ML-DSA-87 (32 octets)         | `encodeV5SecretKey` | `createV5Signer`                         |
| `"k5.public.…"` | The public key of ML-DSA-87 (2592 octets) | `encodeV5PublicKey` | `createV5Verifier`                       |

```ts
import {
  createV5Encryptor,
  createV6Encryptor,
  encodeV6LocalKey,
  PasetoError,
} from "@webpqc/paseto";

// "k6.local.…": the octets, and what they are for.
const key = encodeV6LocalKey(crypto.getRandomValues(new Uint8Array(32)));

const encryptor = await createV6Encryptor(key);
encryptor.destroy();

// A key of "v6.local" is not one of "v5.local".
try {
  await createV5Encryptor(key);
} catch (e: unknown) {
  console.log(e instanceof PasetoError); // true
}
```

Nothing else is a key: octets alone, a key of the other version, a key of
another type (e.g. the seed of a signer for an encryptor), and a string which is
not the one encoding of the octets are all rejected with `PasetoError`, as the
specification of PASETO requires
([Algorithm Lucidity](https://github.com/paseto-standard/paseto-spec/blob/v1.1.0/docs/02-Implementation-Guide/03-Algorithm-Lucidity.md)).

### Signed tokens ("public")

The signers and the verifiers are given the functions of ML-DSA of the parameter
set of the version: ML-DSA-44 for Version 6, and ML-DSA-87 for Version 5. The
private key is the seed of 32 octets, as [`@webpqc/mldsa`](../mldsa/) generates
it.

```ts
import {
  createV6Signer,
  createV6Verifier,
  encodeV6PublicKey,
  encodeV6SecretKey,
} from "@webpqc/paseto";
import {
  createMlDsa44Signer,
  createMlDsa44Verifier,
  deriveMlDsa44KeyPair,
  generateMlDsa44KeyPair,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa44KeyPair();

const signer = await createV6Signer(
  encodeV6SecretKey(sk), // "k6.secret.…"
  deriveMlDsa44KeyPair,
  createMlDsa44Signer,
);
// "v6.public.aGVsbG8gd29ybGQ..."
const token = await signer.sign(new TextEncoder().encode("hello world"));
signer.destroy();

const verifier = await createV6Verifier(
  encodeV6PublicKey(pk), // "k6.public.…"
  createMlDsa44Verifier,
);
const { payload } = await verifier.verify(token);
```

`verify` throws `PasetoError` for a token which is not of "v6.public", or whose
signature is not valid. `createV5Signer` and `createV5Verifier` are the same
with `deriveMlDsa87KeyPair`, `createMlDsa87Signer` and `createMlDsa87Verifier`:
the functions of another parameter set are rejected.

Anything with `alg` and `sign(msg)` signs, and anything with `alg` and
`verify(sig, msg)` verifies, e.g. a key of the Web Cryptography API in a runtime
which has ML-DSA:

```ts
import type { CreateMlDsaVerifier } from "@webpqc/paseto";

const createVerifier: CreateMlDsaVerifier = async (pk) => {
  const key = await crypto.subtle.importKey(
    "raw-public" as "raw",
    pk as BufferSource,
    "ML-DSA-44",
    false,
    ["verify"],
  );
  return {
    alg: "ML-DSA-44",
    verify: (sig, msg) =>
      crypto.subtle.verify(
        "ML-DSA-44",
        key,
        sig as BufferSource,
        msg as BufferSource,
      ),
  };
};
```

### Encrypted tokens ("local")

The key is 32 random octets, for one version.

```ts
import {
  createV6Decryptor,
  createV6Encryptor,
  encodeV6LocalKey,
} from "@webpqc/paseto";

const key = encodeV6LocalKey(crypto.getRandomValues(new Uint8Array(32)));

const encryptor = await createV6Encryptor(key);
// "v6.local...."
const token = await encryptor.encrypt(new TextEncoder().encode("hello world"));
encryptor.destroy();

const decryptor = await createV6Decryptor(key);
const { payload } = await decryptor.decrypt(token);
decryptor.destroy();
```

`decrypt` throws `PasetoError` for a token which is not of "v6.local", or which
is not authentic. `createV5Encryptor` and `createV5Decryptor` are the same, with
the algorithms of the Web Cryptography API of the runtime.

### Footers and implicit assertions

A footer is in the token, not encrypted but authenticated. An implicit assertion
is authenticated without being in the token: who reads the token has to give the
same one. Both are octets.

```ts
import {
  createV6Decryptor,
  createV6Encryptor,
  decodeFooter,
  encodeV6LocalKey,
} from "@webpqc/paseto";

const utf8 = (text: string) => new TextEncoder().encode(text);
const keys = new Map([
  ["key-1", encodeV6LocalKey(crypto.getRandomValues(new Uint8Array(32)))],
]);

const encryptor = await createV6Encryptor(keys.get("key-1")!);
const token = await encryptor.encrypt(utf8("hello world"), {
  footer: utf8("key-1"),
  implicitAssertion: utf8("tenant:42"),
});
encryptor.destroy();

// The footer, not authenticated yet, names the key.
const key = keys.get(new TextDecoder().decode(decodeFooter(token)));
if (key === undefined) {
  throw new Error("unknown key");
}
const decryptor = await createV6Decryptor(key);
const { payload, footer } = await decryptor.decrypt(token, {
  implicitAssertion: utf8("tenant:42"),
  maxLength: 65536, // rather than 1 MiB by default
});
decryptor.destroy();
```

The option `footer` of `decrypt` and of `verify` is the footer which the token
has to have, compared in constant time.

### Claims

`encryptClaims`, `decryptClaims`, `signClaims` and `verifyClaims` make and read
the tokens whose payload is a JSON object of claims, with an encryptor, a
decryptor, a signer or a verifier of either version, and the same options of the
token.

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
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa44KeyPair();

const signer = await createV6Signer(
  encodeV6SecretKey(sk),
  deriveMlDsa44KeyPair,
  createMlDsa44Signer,
);
const token = await signClaims(
  signer,
  {
    iss: "https://issuer.example",
    sub: "alice",
    aud: "https://app.example",
  },
  { expiresIn: 300 }, // seconds, rather than 1 hour by default
);
signer.destroy();

const verifier = await createV6Verifier(
  encodeV6PublicKey(pk),
  createMlDsa44Verifier,
);
const { claims } = await verifyClaims(verifier, token, {
  issuer: "https://issuer.example",
  audience: "https://app.example",
  clockTolerance: 30, // seconds
});
// claims.exp: e.g. "2039-01-01T00:05:00Z"
```

A token expires: claims which have no "exp" are given the one of `expiresIn`,
which is 1 hour by default, as the specification recommends, and a token which
has no "exp" is rejected. Give `nonExpiring: true` to both sides for a token
which never expires.

The token is authenticated first, and then the claims, which are checked where
the token has them:

| Claim | Checked                                                |
| ----- | ------------------------------------------------------ |
| "exp" | It has to be there, and the current time not after it. |
| "nbf" | The current time has to be on or after it.             |
| "iat" | It must not be in the future.                          |
| "iss" | It has to be `issuer`, if that is given.               |
| "sub" | It has to be `subject`, if that is given.              |
| "aud" | It has to be `audience`, if that is given.             |
| "jti" | It has to be `tokenId`, if that is given.              |

"exp", "nbf" and "iat" are DateTime strings of
[RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html#section-5.6), e.g.
`"2039-01-01T00:00:00Z"` or `"2039-01-01T09:00:00+09:00"`, and the others are
strings. The times are compared with the clock of the runtime, or with the
option `now` (a DateTime), each allowed `clockTolerance` seconds. Name in
`requiredClaims` the other claims which a token has to have. The rest is the
application's to check, e.g. that "jti" is not used twice.

The claims which `decryptClaims` and `verifyClaims` give are objects without a
prototype, at any depth: they have the claims of the token and nothing else, so
`claims.admin` is `undefined` for a token which has no "admin", whatever
`Object.prototype` has. They have no `toString` or `hasOwnProperty` either: use
`Object.hasOwn(claims, name)`.

`@webpqc/paseto/v5`, `@webpqc/paseto/v6` and `@webpqc/paseto/claims` export the
same functions, for a runtime which runs the package without bundling it.

## Bundle size

An application bundles only the versions and the roles which it names: each is a
function of its own module, what makes a token and what reads one are separate
modules, and no module runs code when it is loaded. ML-DSA is not in the
package. Sizes, bundled by esbuild (`--bundle --format=esm --minify`) and
compressed with `gzip -9`, in bytes:

| Application uses                      | Minified | Gzipped |
| ------------------------------------- | -------- | ------- |
| `createV6Signer`                      | 3,196    | 1,522   |
| `createV6Verifier`                    | 3,526    | 1,635   |
| `createV6Encryptor`                   | 6,136    | 2,747   |
| `createV6Decryptor`                   | 6,934    | 3,021   |
| `createV5Encryptor`                   | 3,890    | 1,684   |
| `createV5Decryptor`                   | 4,682    | 1,983   |
| `encodeV6LocalKey`                    | 989      | 602     |
| `signClaims`                          | 2,831    | 1,336   |
| `verifyClaims`                        | 4,098    | 1,766   |
| `createV6Verifier` and `verifyClaims` | 7,307    | 3,029   |
| the whole package                     | 16,638   | 6,201   |

"v6.local" has XChaCha20 and BLAKE2b of the package, which the Web Cryptography
API does not have. What makes a key out of octets is a module of its own too: an
application whose keys are PASERK already does not bundle it. The
[test](./test/treeshake/) fails if a bundle has a part of the package which the
application does not use.

## Security considerations

- **Do not trust the footer of a token which is not authenticated.** Use it only
  to choose among the application's own keys, as `decodeFooter` gives it, and
  never take a key from it.
- **Look up a key by its ID in a `Map`, not a plain object**, where
  `"__proto__"` would find `Object.prototype`.
- **A key is for one version and one purpose**, which it tells, and it is
  rejected for another. Keep a key as its PASERK and not as octets, and do not
  make two keys out of the same octets (e.g. with `encodeV5LocalKey` and
  `encodeV6LocalKey`, or with `encodeV6LocalKey` and `encodeV6SecretKey`): the
  package cannot tell that.
- **A key is as secret as its octets**, but for one of the type `public`. Being
  a string, it cannot be erased as octets can: `destroy()` erases what the
  instance holds, and not the string which the application has.
- **Do not put a key in a footer**, not even a public one: PASERK allows there
  only the ID of a key or a key which is wrapped, which are not implemented.
- **A token of "public" is not encrypted**: anyone reads its payload.
- **A footer is not encrypted either**, in a token of either purpose.
- **Read claims with `decryptClaims` or `verifyClaims`, not `decrypt` or
  `verify`**, which do not look at the payload. Give `audience` where the tokens
  are for audiences, and an implicit assertion or `issuer` where one key makes
  tokens of more than one kind.
- **`createV5Verifier` and `createV6Verifier` check only the size of a public
  key.**
- **The signers sign as the function of ML-DSA which they are given does**: the
  ones of `@webpqc/mldsa` sign with fresh randomness (the hedged variant of FIPS
  204). The specification permits it and the deterministic one.
- **Nothing here runs in constant time by guarantee**: the code avoids branches
  and lookups which depend on secrets, and compares tags in constant time, but a
  JavaScript engine does not promise it.
- **A token is read up to 1 MiB.** Lower the limit with `maxLength` where
  possible.

## Limitations

- Only Version 5 and Version 6: the earlier versions (`v1` to `v4`), whose
  signatures are not post-quantum, are not implemented.
- Of PASERK, only the types which are a key as it is, `local`, `secret` and
  `public` of `k5` and `k6`. The IDs of keys (`lid`, `sid`, `pid`) and the keys
  which are wrapped (`local-wrap`, `secret-wrap`, `local-pw`, `secret-pw`,
  `seal`) are not implemented yet.
- A footer and an implicit assertion are octets: a footer which is JSON is the
  application's to write and to parse, with care, as it is read before the token
  is authenticated.
- A signature of ML-DSA alone is 3,227 characters in a token of "v6.public", and
  6,170 in one of "v5.public": a token may not fit in a cookie, nor in an HTTP
  header field whose size a server limits to 4 or 8 KB.
- "v5.local" needs AES-CTR, HMAC and HKDF of the Web Cryptography API, and so
  does not run on Fastly Compute, which has neither HKDF nor AES-CTR (as of
  `@fastly/js-compute` 4.4.2): `createV5Encryptor` and `createV5Decryptor`
  reject there with the error of the runtime. "v5.public" and Version 6 run
  there: "v6.local" needs nothing of the runtime but random numbers.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
