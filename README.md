<p align="center">
  <img src="./assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>
<div align="center">
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
Post-Quantum Cryptography implementations written in TypeScript for various JavaScript runtimes.<br>
</div>
<p></p>

This repository is a monorepo that has the following packages:

| package                                    | registry                                                                                                                                                                                                      | description                                                                                                                                                                                                                  |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [@webpqc/mlkem](./packages/mlkem/)         | [![npm](https://img.shields.io/npm/v/@webpqc/mlkem?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/mlkem) [![JSR](https://jsr.io/badges/@webpqc/mlkem)](https://jsr.io/@webpqc/mlkem)                 | An ML-KEM (NIST FIPS 203) implementation. Published as `@webpqc/mlkem` on JSR and npm. [mlkem](https://www.npmjs.com/package/mlkem) on npm has the same content and is still maintained, but `@webpqc/mlkem` is recommended. |
| [@webpqc/mldsa](./packages/mldsa/)         | [![npm](https://img.shields.io/npm/v/@webpqc/mldsa?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/mldsa) [![JSR](https://jsr.io/badges/@webpqc/mldsa)](https://jsr.io/@webpqc/mldsa)                 | An ML-DSA (NIST FIPS 204) implementation. Published as `@webpqc/mldsa` on JSR and npm.                                                                                                                                       |
| [@webpqc/slhdsa](./packages/slhdsa/)       | [![npm](https://img.shields.io/npm/v/@webpqc/slhdsa?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/slhdsa) [![JSR](https://jsr.io/badges/@webpqc/slhdsa)](https://jsr.io/@webpqc/slhdsa)             | An SLH-DSA (NIST FIPS 205) implementation. Published as `@webpqc/slhdsa` on JSR and npm.                                                                                                                                     |
| [@webpqc/fndsa](./packages/fndsa/)         | [![npm](https://img.shields.io/npm/v/@webpqc/fndsa?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/fndsa) [![JSR](https://jsr.io/badges/@webpqc/fndsa)](https://jsr.io/@webpqc/fndsa)                 | An experimental FN-DSA implementation: Falcon of the round 3 submission, as FIPS 206 is not published yet. Published as `@webpqc/fndsa` on JSR and npm. Its outputs will change.                                             |
| [@webpqc/hqc](./packages/hqc/)             | [![npm](https://img.shields.io/npm/v/@webpqc/hqc?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/hqc) [![JSR](https://jsr.io/badges/@webpqc/hqc)](https://jsr.io/@webpqc/hqc)                         | An experimental HQC (HQC specifications v5.1) implementation. Published as `@webpqc/hqc` on JSR and npm. At an early stage: the API may change.                                                                              |
| [@webpqc/hybridkem](./packages/hybridkem/) | [![npm](https://img.shields.io/npm/v/@webpqc/hybridkem?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/hybridkem) [![JSR](https://jsr.io/badges/@webpqc/hybridkem)](https://jsr.io/@webpqc/hybridkem) | An experimental PQ/T hybrid KEM implementation for the Web Cryptography API. Published as `@webpqc/hybridkem` on JSR and npm. At an early stage: the API may change.                                                         |
| [@webpqc/jose](./packages/jose/)           | [![npm](https://img.shields.io/npm/v/@webpqc/jose?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/jose) [![JSR](https://jsr.io/badges/@webpqc/jose)](https://jsr.io/@webpqc/jose)                     | An experimental JOSE (JWK, JWS and JWT) implementation for PQC. Published as `@webpqc/jose` on JSR and npm. At an early stage: the API may change.                                                                           |
| [@webpqc/cose](./packages/cose/)           | [![npm](https://img.shields.io/npm/v/@webpqc/cose?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/cose) [![JSR](https://jsr.io/badges/@webpqc/cose)](https://jsr.io/@webpqc/cose)                     | An experimental COSE (COSE_Key, COSE_Sign1 and CWT) implementation for PQC. Published as `@webpqc/cose` on JSR and npm. At an early stage: the API may change.                                                               |
| [@webpqc/paseto](./packages/paseto/)       | [![npm](https://img.shields.io/npm/v/@webpqc/paseto?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/paseto) [![JSR](https://jsr.io/badges/@webpqc/paseto)](https://jsr.io/@webpqc/paseto)             | An experimental PASETO (Version 5 and 6) implementation for PQC. Published as `@webpqc/paseto` on JSR and npm. At an early stage: the API may change.                                                                        |

See the README of each package for installation and usage, and
[samples](./samples/) for small applications which run on Node.js, Deno and Bun.

## Design Direction

webpqc runs each operation on the Web Cryptography API where the runtime
supports
[Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/).
Each package also ships pure TypeScript implementations. Pass one as `fallback`,
and the operation works on any JavaScript runtime.

### Web Cryptography API with TypeScript Fallback

Without options, a function uses Web Crypto only, and rejects when the runtime
lacks support. An application which only runs where the native implementation
is, e.g. on a server, bundles nothing of the TypeScript implementation. With
[@webpqc/mlkem](./packages/mlkem/):

```ts
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from "@webpqc/mlkem";

// Web Crypto only: each function rejects when the runtime lacks ML-KEM-768.
const [pk, sk] = await generateMlKem768KeyPair();

const sender = await createMlKem768Encapsulator(pk);
const [ct, ssS] = await sender.encap();

const recipient = await createMlKem768Decapsulator(sk);
const ssR = await recipient.decap(ct);
// Erase the private key which the decapsulator holds.
recipient.destroy();
```

With `fallback`, a function uses Web Crypto when available, and otherwise the
TypeScript implementation which it is given. On Node.js, the fallback is also
used where the native implementation would print an `ExperimentalWarning`. The
same code runs on any JavaScript runtime, with the same results:

```ts
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
  mlKem768Decap,
  mlKem768Encap,
  mlKem768KeyGen,
} from "@webpqc/mlkem";

// Web Crypto when available, otherwise the TypeScript fallback.
const [pk, sk] = await generateMlKem768KeyPair({ fallback: mlKem768KeyGen });

const sender = await createMlKem768Encapsulator(pk, {
  fallback: mlKem768Encap,
});
const [ct, ssS] = await sender.encap();

const recipient = await createMlKem768Decapsulator(sk, {
  fallback: mlKem768Decap,
});
const ssR = await recipient.decap(ct);
// Erase the private key which the decapsulator holds.
recipient.destroy();
```

Each fallback matches one operation and parameter set, as `mlKem768KeyGen`,
`mlKem768Encap` and `mlKem768Decap` above. The other packages follow the same
pattern: for example, pass `mlDsa65Sign` to `createMlDsa65Signer`. Add
`forceFallback: true` to always use the TypeScript fallback.

Some operations always need a fallback:

- ML-DSA and ML-KEM: using an expanded private key.
- ML-DSA and SLH-DSA: signing with a supplied `seed`.
- SLH-DSA: deterministic signing, and verifying non-empty contexts on runtimes
  without Web Crypto support for them.
- HQC and FN-DSA: every operation, including key derivation.

[Hybrid KEMs](./packages/hybridkem/) take one fallback per component. X25519 can
use the `x25519` fallback. P-256 and P-384 require Web Crypto ECDH.

## State of PQC in Web Runtimes

As a side project, webpqc monitors how far post-quantum cryptography has come in
the Web platform. The
[State of PQC in Web Runtimes](https://dajiaji.github.io/webpqc/status/) page
shows which JavaScript runtimes (browsers, server-side and edge runtimes) have
the native implementations, and what this project does on each of them. The
statuses are measured on the runtimes by CI every week. See [status](./status/)
for details.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.

## References

- [NIST FIPS 202: SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions](https://csrc.nist.gov/pubs/fips/202/final)
- [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
- [Falcon specification v1.2: Falcon: Fast-Fourier Lattice-based Compact Signatures over NTRU](https://falcon-sign.info/falcon.pdf)
- [HQC specifications v5.1: Hamming Quasi-Cyclic](https://pqc-hqc.org/resources.html)
- [Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)
- [draft-irtf-cfrg-hybrid-kems-12: Hybrid PQ/T Key Encapsulation Mechanisms](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/12/)
- [draft-irtf-cfrg-concrete-hybrid-kems-04: Concrete Hybrid PQ/T Key Encapsulation Mechanisms](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/)
- [draft-connolly-cfrg-xwing-kem-10: X-Wing: general-purpose hybrid post-quantum KEM](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/10/)
- [RFC 7748: Elliptic Curves for Security](https://www.rfc-editor.org/rfc/rfc7748.html)
- [RFC 7515: JSON Web Signature (JWS)](https://www.rfc-editor.org/rfc/rfc7515.html)
- [RFC 7519: JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519.html)
- [RFC 7638: JSON Web Key (JWK) Thumbprint](https://www.rfc-editor.org/rfc/rfc7638.html)
- [RFC 8392: CBOR Web Token (CWT)](https://www.rfc-editor.org/rfc/rfc8392.html)
- [RFC 8949: Concise Binary Object Representation (CBOR)](https://www.rfc-editor.org/rfc/rfc8949.html)
- [RFC 9052: COSE Structures and Process](https://www.rfc-editor.org/rfc/rfc9052.html)
- [RFC 9679: COSE Key Thumbprint](https://www.rfc-editor.org/rfc/rfc9679.html)
- [RFC 9964: ML-DSA for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964.html)
- [draft-ietf-cose-sphincs-plus-12: SLH-DSA for JOSE and COSE](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/12/)
- [draft-ietf-cose-falcon-07: FN-DSA for JOSE and COSE](https://datatracker.ietf.org/doc/draft-ietf-cose-falcon/07/)
- [PASETO specification: Platform-Agnostic Security Tokens](https://github.com/paseto-standard/paseto-spec/tree/v1.1.0)
- [PASERK: Platform-Agnostic Serialized Keys](https://github.com/paseto-standard/paserk/tree/v1.1.0)
