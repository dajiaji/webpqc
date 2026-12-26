# Changes

## Version 0.3.0

Released 2026-12-26

- The npm package is compiled to ES2022, as the other packages of webpqc are,
  not to ES2021, and says `"sideEffects": false` also in `esm/package.json`,
  where a bundler such as esbuild reads it. The sizes of its bundles do not
  change.
- Encode and decode what is not secret with `Uint8Array.prototype.toBase64` and
  `Uint8Array.fromBase64` of the runtime, if it has them: the header, the
  payload and the signature of a JWS or a JWT, a public key ("pub"), and a JWK
  Thumbprint. For a signature or a public key of ML-DSA, of thousands of octets,
  they are from 5 times as fast as the code of the package (decoding a public
  key) to more than 30 times (encoding a signature) on Node.js 26, and that code
  was most of what `signJws`, `verifyJws`, `importPublicJwk` and
  `calculateJwkThumbprint` took besides the algorithm itself. With a signer and
  a verifier of `@webpqc/mldsa` which delegate to the Web Cryptography API,
  signing, verifying and importing a key took up to 23% more time than with
  `jose` (panva/jose) on Node.js 26, and now take as much, within 4%. What is
  accepted does not change: a string is still rejected unless it is the one
  encoding of its octets, with no padding and no white space, which the decoder
  of a runtime takes. A private key ("priv") is encoded and decoded as before,
  by code whose time does not depend on the octets, and so is everything in a
  runtime which has neither function. A minified bundle grows by about 190 bytes
  for what encodes (270 bytes for one which does nothing but `exportPublicJwk`
  or `exportPrivateJwk`), and by about 280 bytes for what decodes.
- `verifyJws` and `verifyJwt` with the option `typ` compare "typ" of the header
  with it as a string first, and as media types only if the two differ. What is
  accepted does not change.

## Version 0.2.0

Released 2026-12-11

- `signJws` and `signJwt` read the option `header`, and `calculateJwkThumbprint`
  the option `hash`, only if the options have them themselves, as the other
  options are read. An inherited one was taken for an option of the caller: with
  a `header` which something else had put in `Object.prototype`, e.g. a merge of
  untrusted data which is vulnerable to prototype pollution,
  `signJws(signer, payload, {})` signed its parameters, such as "kid" and "typ",
  and with a `hash` a thumbprint was computed with another hash function. A call
  with no options was not affected.
- Add JWT (RFC 7519) as `@webpqc/jose/jwt`, which `@webpqc/jose` also exports:
  `signJwt`, which is `signJws` of claims, and `verifyJwt`, which is `verifyJws`
  whose payload has to be a JSON object of claims, which are checked once the
  signature is verified. The registered claims have to be of their types. "exp",
  "nbf" and "iat" are checked against the current time, or the option `now`,
  allowed the option `clockTolerance`: a JWT issued in the future is rejected.
  "iss", "sub" and "aud" have to be the options `issuer`, `subject` and
  `audience`, if they are given, and a JWT which has "aud" is rejected without
  `audience` (RFC 7519, Section 4.1.3). No claim is required unless the option
  `requiredClaims` names it, and the option `maxTokenAge` limits the age from
  "iat". The claims are read as the JWS header is: one which has, at any depth,
  a member named `"__proto__"`, a lone surrogate, or two members of one name is
  rejected.
- Give the header of `verifyJws`, `verifyJwt` and `decodeJwsHeader`, and the
  claims of `verifyJwt`, as objects without a prototype, at any depth. The
  header was a plain object, so an application which read a parameter which the
  JWS did not have, e.g. `header.kid`, was given what a polluted
  `Object.prototype` had. They have no `toString` or `hasOwnProperty`: use
  `Object.hasOwn`.
- Fix the checks of a JWS header and of the claims of a JWT on LLRT
  (v0.10.0-beta), whose `JSON.parse` calls no reviver and takes a member named
  `"__proto__"` for the prototype of the object: a header or claims which have a
  lone surrogate or `"__proto__"` were accepted there. They are now checked
  without a reviver, and `"__proto__"` is looked for in the JSON text.
- Fix a header or claims of a few thousand levels, e.g. of arrays in arrays,
  making `signJws` and `signJwt` throw a `RangeError` and not a `JoseError`. Any
  depth which `JSON.parse` takes is checked now.
- Fix the npm package running code when it is loaded: a polyfill of
  `Object.hasOwn`, which a bundler which does not find `sideEffects` of the
  package, e.g. esbuild, kept in every bundle (254 bytes minified). The package
  no longer uses `Object.hasOwn`.

## Version 0.1.0

Released 2026-12-06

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
- Add limits of the length of a JWS to `verifyJws` and `decodeJwsHeader`, which
  reject one longer than them before it is split or decoded: `maxLength` of the
  whole JWS (1,048,576 characters by default) and `maxHeaderLength` of its
  header (65,536 characters by default), which the new option objects
  `JwsVerifyOptions` and `JwsDecodeOptions` change. `Infinity` lifts a limit.
- Reject a JWS header which has two members of one name, at any depth, in
  `verifyJws` and `decodeJwsHeader`. The last of them was taken, as RFC 7515
  lets a parser do, but another implementation may take the first.
- Reject a JWS header which has a lone surrogate in a name or a string, at any
  depth, in `verifyJws`, `decodeJwsHeader` and `signJws`.
- Reject a signer and a verifier whose `alg` is "" or "none". `verifyJws` now
  throws a `JoseError` for a verifier without `alg` of such a string, also for
  no verifier, before the JWS is read, where it threw a `TypeError` for some.
- Reject an algorithm which is not an object of a non-empty `alg` and of sizes
  which are non-negative integers, in all the functions for JWK. A size such as
  1.5 decoded a key of another size.
- Add the option `typ` to `verifyJws`, which rejects a JWS whose "typ" is not
  the media type of the option, compared as media types are: whatever the case
  of the letters of the type and the subtype, and with or without
  "application/", but with the parameters as they are (explicit typing, RFC
  8725, Section 3.11). "typ" is not checked without it.
- Add `importKeyPairJwk`, which gives the public key and the private key of a
  JWK once the function of the algorithm which derives a key pair, such as
  `deriveMlDsa65KeyPair`, tells that "pub" is the public key of "priv".
- Add `checkJwkUsage`, which checks that "use" and "key_ops" of a JWK, if it has
  them, are valid, and are for what the key is to be used for, as the Web
  Cryptography API does.
- Note in the documentation of the algorithms of ML-KEM and SLH-DSA that their
  values of "alg" are experimental, and add "Security considerations" to the
  README.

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
