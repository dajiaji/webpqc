# Changes

## Unreleased

- Fix a parameter of a JWK or of a JWS header being read from its prototype:
  `importPublicJwk` and `importPrivateJwk` took "kty", "alg", "pub" and "priv",
  and `verifyJws` took "alg", "crit" and "b64", which a polluted
  `Object.prototype` had, for the ones of a JWK or a header which had none. Now
  only the own parameters are read.
- Reject a JWS header which has a member named `__proto__` at any depth, in
  `verifyJws`, `decodeJwsHeader` and `signJws`. It was given as an own property,
  which an application copying the header with assignment, e.g. with
  `Object.assign` or a deep merge, took for the prototype of the copy.
- Reject "crit" in the option `header` of `signJws`, which made a JWS that
  `verifyJws` rejects.

## Version 0.0.1

Released 2026-12-05

- Add JWK: the functions `exportPublicJwk`, `exportPrivateJwk`,
  `importPublicJwk`, `importPrivateJwk` and `calculateJwkThumbprint` for the
  keys of ML-DSA (RFC 9964), ML-KEM and SLH-DSA (Modern Algorithms in the Web
  Cryptography API) as JWKs of the key type "AKP".
- Add JWS: the functions `signJws`, `verifyJws` and `decodeJwsHeader` for JWSs
  in the JWS Compact Serialization (RFC 7515) which are signed with ML-DSA
  (RFC 9964) or SLH-DSA, by a signer and a verifier which the application gives,
  such as the ones of `@webpqc/mldsa` and `@webpqc/slhdsa`. "alg" of a JWS is
  `alg` of the signer and of the verifier.
