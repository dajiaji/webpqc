# @webpqc/cose

[![JSR](https://jsr.io/badges/@webpqc/cose)](https://jsr.io/@webpqc/cose)
[![npm](https://img.shields.io/npm/v/@webpqc/cose?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/cose)

Dependency-free TypeScript for post-quantum COSE signatures. Import just
`@webpqc/cose/key`, `@webpqc/cose/sign1` or `@webpqc/cose/cwt` when needed. The
caller supplies the signer or verifier.

> [!WARNING]
> Experimental and unaudited. Draft identifiers and wire formats may change.
> FN-DSA uses the padded round 3 Falcon examples, with no claim of FIPS 206
> interoperability.

| Algorithm                       | COSE alg               | Specification                                                                                        |
| ------------------------------- | ---------------------- | ---------------------------------------------------------------------------------------------------- |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | -48, -49, -50          | [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)                                              |
| SLH-DSA-SHAKE-128s              | -62 (provisional)      | [draft-ietf-cose-sphincs-plus-12](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/12/) |
| FN-DSA-512, FN-DSA-1024         | -59, -60 (provisional) | [draft-ietf-cose-falcon-07 Appendix A](https://datatracker.ietf.org/doc/draft-ietf-cose-falcon/07/)  |

## Installation

`@webpqc/cose` is published on [JSR](https://jsr.io/@webpqc/cose) and
[npm](https://www.npmjs.com/package/@webpqc/cose). This ESM-only package targets
Node.js 20 or later and web runtimes. Install it and a signature provider with
one of these commands.

```sh
# npm
npm install @webpqc/cose @webpqc/mldsa
# JSR
npx jsr add @webpqc/cose @webpqc/mldsa
# Deno
deno add jsr:@webpqc/cose jsr:@webpqc/mldsa
```

## Usage

Sign and verify an [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html)
COSE_Sign1 with a detached payload and external authenticated data.

```ts
import {
  calculateCoseKeyThumbprint,
  type CoseHeader,
  exportPublicCoseKey,
  importPublicCoseKey,
  ML_DSA_65,
  signCoseSign1,
  verifyCoseSign1,
} from "@webpqc/cose";
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });
const kid = await calculateCoseKeyThumbprint(ML_DSA_65, pk);
const trustedKey = exportPublicCoseKey(ML_DSA_65, pk, { kid, keyOps: [2] });
const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
const payload = new TextEncoder().encode("hello");
const externalAad = new TextEncoder().encode("example application");
const typ = "application/example+cbor";
const protectedHeader: CoseHeader = new Map();
protectedHeader.set(4, kid);
protectedHeader.set(16, typ);
const message = await signCoseSign1(signer, payload, {
  protectedHeader,
  externalAad,
  detached: true,
});
signer.destroy();

const verifier = await createMlDsa65Verifier(
  importPublicCoseKey(ML_DSA_65, trustedKey),
  { fallback: mlDsa65Verify },
);
await verifyCoseSign1(verifier, message, {
  typ,
  externalAad,
  detachedPayload: payload,
});
```

Use `tagged: false` for an untagged COSE_Sign1. By default the payload is
embedded and the message carries CBOR tag 18. Set the `typ` verification option
to require an exact match for the protected type (label 16).

## Signed CWTs

[CBOR Web Tokens](https://www.rfc-editor.org/rfc/rfc8392.html) use numeric
labels for registered claims. Use `extra` (a Map) for other labels. `signCwt`
includes tag 18. Set `tagged: true` to add outer tag 61.

`signCwt` sets the protected
[RFC 9596](https://www.rfc-editor.org/rfc/rfc9596.html) `typ` to CoAP
Content-Format 61 by default. Both signing and verification accept 61 or the
exact string `application/cwt`. This package requires explicit typing by
default, even though RFC 9596 makes it optional.

```ts
import {
  type CoseSigner,
  type CoseVerifier,
  signCwt,
  verifyCwt,
} from "@webpqc/cose";

async function example(signer: CoseSigner, verifier: CoseVerifier) {
  const token = await signCwt(signer, {
    iss: "https://issuer.example",
    sub: "alice",
    aud: "https://app.example",
    exp: Math.floor(Date.now() / 1000) + 300,
  });
  const { claims } = await verifyCwt(verifier, token, {
    issuer: "https://issuer.example",
    audience: "https://app.example",
    requiredClaims: ["exp", "sub"],
  });
  return claims.sub;
}
```

Times are in seconds. Expiration is optional unless required explicitly. A token
with `aud` requires a matching expected audience. Check custom claims in the
application after verification.

## Security considerations

- Use separate signing keys for different purposes. If a key is shared, require
  a distinct protected `typ` for each use and restrict which types each signing
  endpoint may issue. Where both sides agree on a protocol, pass the same
  purpose-specific `externalAad` bytes on both sides.
- Use `verifyCwt` for claims. Without an expected `typ`, `verifyCoseSign1`
  checks only the signature and message structure and can also accept a signed
  claims set. The outer CBOR tag is outside the signature. Label 3 describes the
  payload and does not establish the type of the whole object.
- Only set `allowMissingTyp: true` for legacy CWTs with a separate key or
  application context. This permits a missing type but still rejects an explicit
  mismatch. Unprotected `typ` is always rejected.
- Use `decodeCwtHeader` (including for tag 61) or `decodeCoseSign1Header` only
  for untrusted hints such as a `kid` for a trusted key lookup. Choose the
  algorithm independently. Unprotected headers remain unauthenticated.
- Do not use the bytes of a message as its identity. The outer tag, the
  unprotected header and the encoding of CBOR lengths are outside the signature,
  so one signed message has many accepted encodings. Track replay or revocation
  by signed content such as `cti`, never by a hash of the message.
- A message longer than `maxLength` octets, 1 MiB by default, is rejected before
  it is copied or decoded. Lower the limit to what the application expects, or
  pass `Infinity` for none. A detached payload is not counted.

## Keys and encoding

- Import and export AKP keys as CBOR bytes. Use `importKeyPairCoseKey` with a
  derivation callback to check that both keys match. `importPrivateCoseKey`
  checks structure, sizes and signing usage only. The callback receives the
  encoded private key (the seed for ML-DSA). Use `deriveMlDsa65KeyPair` for
  ML-DSA-65. SLH-DSA-SHAKE-128s needs the first 48 bytes as its seed. Falcon key
  generation takes a separate seed, so its key generation function cannot
  validate an encoded private key.
- [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html) thumbprints are binary
  digests of the deterministic public key representation. SHA-256 is the
  default.
- If present, `key_ops` must be a nonempty array of distinct signing (1) or
  verification (2) operations. A public key requires exactly `[2]`. A private
  key must permit signing and may also permit verification. Keys listing other
  operations are rejected.
- The internal CBOR subset supports definite lengths, safe integers, byte
  strings, UTF-8 text, booleans, null, arrays and maps with integer or text
  labels. CWT claims also accept finite floating-point numbers. Duplicate
  labels, nested tags and nesting deeper than 32 levels are rejected. Only
  protected alg, content type, kid and typ are supported as critical headers.
