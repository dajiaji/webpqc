# Security Policy

This policy applies to all the packages of this repository.

## Supported Versions

| Package                                    | Description                                                     | Supported versions                |
| ------------------------------------------ | --------------------------------------------------------------- | --------------------------------- |
| [@webpqc/mlkem](./packages/mlkem/)         | ML-KEM (NIST FIPS 203)                                          | `3.1.x` and `2.7.x`               |
| [@webpqc/mldsa](./packages/mldsa/)         | ML-DSA (NIST FIPS 204)                                          | `1.x`                             |
| [@webpqc/slhdsa](./packages/slhdsa/)       | SLH-DSA (NIST FIPS 205)                                         | `1.x`                             |
| [@webpqc/hqc](./packages/hqc/)             | HQC (HQC specifications v5.1)                                   | `1.x`                             |
| [@webpqc/fndsa](./packages/fndsa/)         | FN-DSA (experimental: Falcon of the round 3 submission)         | The latest published release only |
| [@webpqc/jose](./packages/jose/)           | JOSE (JWK and JWS) for post-quantum cryptography                | The latest published release only |
| [@webpqc/cose](./packages/cose/)           | COSE signatures and CWT for post-quantum cryptography           | The latest published release only |
| [@webpqc/hybridkem](./packages/hybridkem/) | Hybrid KEMs (MLKEM768-X25519, MLKEM768-P256 and MLKEM1024-P384) | The latest published release only |
| [@webpqc/paseto](./packages/paseto/)       | PASETO (Version 5 and 6) for post-quantum cryptography          | The latest published release only |

The packages whose version is `0.x` are at an early stage, and their API may
change. A security fix for them is released as a new version, and is not
backported to the earlier ones.

### @webpqc/mlkem

| Version | Supported          |
| ------- | ------------------ |
| 3.1.x   | :white_check_mark: |
| 3.0.x   | :x:                |
| 2.7.x   | :white_check_mark: |
| < 2.7.0 | :x:                |

This package is also published as [mlkem](https://www.npmjs.com/package/mlkem)
on npm, which has the same content and the same versions: the table applies to
it as well.

Security fixes for `2.7.x` are released as `mlkem` on npm only. `@webpqc/mlkem`
starts at `3.0.0`, and the former JSR package `@dajiaji/mlkem`, which has
`2.7.0` - `2.7.2`, is no longer updated: please switch to `@webpqc/mlkem` on
JSR.

### @webpqc/mldsa

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| 0.x     | :x:                |

A security fix is released as a new version of `1.x`.

### @webpqc/slhdsa

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| 0.x     | :x:                |

A security fix is released as a new version of `1.x`.

### @webpqc/hqc

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| 0.x     | :x:                |

A security fix is released as a new version of `1.x`.

### Others

- [packages/sha3](./packages/sha3/) is not published by itself. It is the SHA-3
  implementation which is copied into the packages above, so a vulnerability in
  it is handled as one of the packages which have it.
- A vulnerability in the code of the `main` branch which is not released yet can
  be reported in the same way.

## Reporting a Vulnerability

Please use maintainer's email: dajiaji@gmail.com

Please include the name and the version of the package which is affected.

DO NOT REPORT SECURITY VULNERABILITIES VIA THE ISSUES OF THIS REPOSITORY.
