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

| package                                    | registry                                                                                                                                                                                          | description                                                                                                                                                                                                                                                         |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [@webpqc/mlkem](./packages/mlkem/)         | [![npm](https://img.shields.io/npm/v/@webpqc/mlkem?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/mlkem) [![JSR](https://jsr.io/badges/@webpqc/mlkem)](https://jsr.io/@webpqc/mlkem)     | An ML-KEM (NIST FIPS 203) implementation. Published as `@webpqc/mlkem` on JSR, and as `@webpqc/mlkem`, [mlkem](https://www.npmjs.com/package/mlkem) and [crystals-kyber-js](https://www.npmjs.com/package/crystals-kyber-js) on npm.                                |
| [@webpqc/mldsa](./packages/mldsa/)         | [![npm](https://img.shields.io/npm/v/@webpqc/mldsa?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/mldsa) [![JSR](https://jsr.io/badges/@webpqc/mldsa)](https://jsr.io/@webpqc/mldsa)     | An ML-DSA (NIST FIPS 204) implementation. Published as `@webpqc/mldsa` on JSR and npm. At an early stage: the API may change.                                                                                                                                       |
| [@webpqc/slhdsa](./packages/slhdsa/)       | [![npm](https://img.shields.io/npm/v/@webpqc/slhdsa?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/slhdsa) [![JSR](https://jsr.io/badges/@webpqc/slhdsa)](https://jsr.io/@webpqc/slhdsa) | An SLH-DSA (NIST FIPS 205) implementation. Published as `@webpqc/slhdsa` on JSR and npm. At an early stage: the API may change.                                                                                                                                     |
| [@webpqc/fndsa](./packages/fndsa/)         | [![npm](https://img.shields.io/npm/v/@webpqc/fndsa?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/fndsa) [![JSR](https://jsr.io/badges/@webpqc/fndsa)](https://jsr.io/@webpqc/fndsa)     | An experimental FN-DSA implementation: Falcon of the round 3 submission, as FIPS 206 is not published yet. Published as `@webpqc/fndsa` on JSR and npm. Its outputs will change.                                                                                    |
| [@webpqc/hqc](./packages/hqc/)             | [![npm](https://img.shields.io/npm/v/@webpqc/hqc?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/hqc) [![JSR](https://jsr.io/badges/@webpqc/hqc)](https://jsr.io/@webpqc/hqc)             | An experimental HQC (HQC specifications v5.1) implementation. Published as `@webpqc/hqc` on JSR and npm. At an early stage: the API may change.                                                                                                                     |
| [@webpqc/hybridkem](./packages/hybridkem/) | Not published yet.                                                                                                                                                                                | An experimental implementation of the post-quantum/traditional hybrid KEMs of the Web Cryptography API: MLKEM768-X25519 (X-Wing), MLKEM768-P256 and MLKEM1024-P384, as draft-irtf-cfrg-concrete-hybrid-kems defines them. At an early stage: the API may change.    |
| [@webpqc/jose](./packages/jose/)           | [![npm](https://img.shields.io/npm/v/@webpqc/jose?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/jose) [![JSR](https://jsr.io/badges/@webpqc/jose)](https://jsr.io/@webpqc/jose)         | An experimental JOSE implementation for post-quantum cryptography: JWK (the key type "AKP" of RFC 9964) for ML-DSA, ML-KEM and SLH-DSA, and JWS and JWT with ML-DSA and SLH-DSA. Published as `@webpqc/jose` on JSR and npm. At an early stage: the API may change. |
| [@webpqc/paseto](./packages/paseto/)       | Not published yet.                                                                                                                                                                                | An experimental PASETO implementation for post-quantum cryptography: Version 5 and Version 6 of the specification of PASETO, which sign with ML-DSA-87 and ML-DSA-44. At an early stage: the API may change.                                                        |

See the README of each package for installation and usage.

## Design Direction

The algorithms are implemented in TypeScript. This project uses the native
implementations defined by
[Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)
when available, and falls back to the TypeScript ones otherwise. This is done
for ML-KEM (`@webpqc/mlkem`), ML-DSA (`@webpqc/mldsa`) and SLH-DSA
(`@webpqc/slhdsa`) so far, and is planned for the other algorithms.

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
