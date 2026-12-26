# Changes

## Version 0.3.0

Released 2026-12-26

- Breaking change. All factories, including `derive*KeyPair`, require an
  explicit `fallback` while native support is unavailable. Pass the matching
  `fnDsa*KeyGen`, `fnDsa*Sign` or `fnDsa*Verify` value. Use
  `forceFallback: true` with it to always choose TypeScript. Passing
  `useWebCrypto` now rejects. Removed `FnDsaCreateOptions` and
  `WebCryptoOption`.
- Expose the parameter set name as `alg` on signers and verifiers for use with
  `@webpqc/cose`.
- The npm package is compiled to ES2022, which the sources are written in, not
  to ES2021, and says `"sideEffects": false` also in `esm/package.json`, where a
  bundler such as esbuild reads it. A bundle of it is now as small as one of the
  sources: minified with esbuild, the whole package is 48.7 KB, where it was
  50.4 KB, and an application which imports the package and uses nothing of it
  bundles nothing, where it bundled 1.8 KB. Each field of a class had become a
  call of `Object.defineProperty()`, and the private members of a class
  `WeakMap`s with helper functions. The package needs a runtime which has the
  fields and the private methods of classes, as every runtime in its `engines`
  and every runtime which it is tested on does.

## Version 0.2.0

Released 2026-12-11

- `createFnDsa*Signer()` and `createFnDsa*Verifier()` read the option
  `useWebCrypto` only if the options have it themselves. With an inherited one,
  e.g. from `Object.prototype` which something else had polluted, a call with
  options which have none, such as `{}`, failed if the value was not valid.

## Version 0.1.0

Released 2026-12-05

- Reduce the size of the code which an application bundles. The keys and the
  signatures do not change.
  - An application which only signs no longer bundles key generation, and one
    which only generates key pairs no longer bundles signing: key generation is
    separated from the signer.
  - The table of the small primes of key generation, and the table of the roots
    of the FFT, are computed instead of being in the code, with integers only,
    so that they are the same in every runtime: the former when a key pair is
    first generated, which takes a few milliseconds (only the primes which the
    parameter set uses are computed), and the latter when the package is loaded.
    The tests compare them with the tables of the reference implementation,
    value for value.

## Version 0.0.1

Released 2026-12-05

- Add FN-DSA-512 and FN-DSA-1024, as an experimental implementation of
  Falcon-512 and Falcon-1024 of the round 3 submission (Falcon specification
  v1.2), since FIPS 206 is not published yet.
