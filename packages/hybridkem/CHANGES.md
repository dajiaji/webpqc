# Changes

## Version 0.2.0

Released 2026-12-26

- **Breaking change:** each hybrid KEM has its own functions, which use the
  hybrid KEM of the runtime's Web Cryptography API: `generate*KeyPair()`,
  `derive*KeyPair()`, `create*Encapsulator()` and `create*Decapsulator()` of
  `MlKem768X25519`, `MlKem768P256` and `MlKem1024P384`, e.g.
  `createMlKem768X25519Encapsulator(pk)`. They take no functions of the
  components. What combines the components is used only where an application
  passes it as the new option `fallback`, which `hybridKemKeyGen()`,
  `hybridKemEncap()` and `hybridKemDecap()` make of the functions of the two
  components, e.g.
  `createMlKem768X25519Encapsulator(pk, { fallback: hybridKemEncap(createMlKem768Encapsulator, createX25519Encapsulator) })`.
  `generateHybridKemKeyPair()`, `deriveHybridKemKeyPair()`,
  `createHybridKemEncapsulator()` and `createHybridKemDecapsulator()` are
  removed: they bundled the combiner and the hash functions whether the runtime
  needed them or not. Without `fallback`, a function now rejects where the Web
  Cryptography API cannot do what it is asked: where the runtime does not have
  the hybrid KEM, where it fails, and for `encap()` with a `seed`. An
  application which passes none bundles nothing but what calls the Web
  Cryptography API: minified with esbuild, one which encapsulates with
  MLKEM768-X25519 is 3.4 KB, where it was 28.3 KB with ML-KEM-768 of
  `@webpqc/mlkem`. With a fallback which has the TypeScript implementation of
  ML-KEM-768, it is 31.8 KB.
- **Breaking change:** the option `useWebCrypto` is removed, with the types
  `KemCreateOptions`, `X25519CreateOptions` and `WebCryptoOption`. Calls with a
  `useWebCrypto` option now reject even if its value is `undefined`. The new
  option `forceFallback: true` is what `useWebCrypto: false` was for the
  function which it is given to, and needs `fallback`. It is not passed on to
  the components: each takes its own options, as `pq` and `t` of the third
  argument of `hybridKemKeyGen()`, `hybridKemEncap()` and `hybridKemDecap()`,
  e.g. `{ pq: { fallback: mlKem768Encap } }` for `@webpqc/mlkem` 4.0.0 or later.
  The options of the hybrid KEM itself were passed on to both of them. What
  `"auto"` did is done wherever `fallback` is given: the hybrid KEM of the Web
  Cryptography API is not used where Node.js prints an `ExperimentalWarning` for
  it. It is used there without `fallback`, as with `useWebCrypto: true`. The
  options are `HybridKemKeyGenOptions`, `HybridKemEncapsulatorOptions` and
  `HybridKemDecapsulatorOptions`, the fallbacks `HybridKemKeyGenFallback`,
  `HybridKemEncapFallback` and `HybridKemDecapFallback`, and the options of the
  components `HybridKemComponentOptions`.
- **Breaking change:** the option `x25519` of the functions of X25519 is renamed
  to `fallback`, and their option `useWebCrypto` is replaced by `forceFallback`
  as above. The type of the options is `X25519Options`. A `fallback` which is
  not a function is rejected, also where the runtime has X25519. The functions
  of P-256 and P-384 take no options: there is no ECDH in TypeScript, and
  `useWebCrypto: false` only made them reject.
- With `fallback`, the functions of X25519 use it for whatever the X25519 of the
  Web Cryptography API fails to do: on a runtime which has a part of it only,
  e.g. one which imports a private key and not a public key, and for a
  u-coordinate which the runtime does not take. They rejected there. A
  decapsulator of X25519 keeps the scalar for the fallback until `destroy()`,
  and only in the Web Cryptography API without one. A decapsulation which fails
  after `destroy()` says that the decapsulator has been destroyed.
- `derive*KeyPair(seed, opts?)` derives the public key in the Web Cryptography
  API where it can (`getPublicKey()`). The components always derived it.
- A decapsulator which is given no `fallback` keeps the private key in the Web
  Cryptography API only, where it cannot be exported: the copy of the seed is
  erased when the decapsulator is created. With `fallback`, it is kept for the
  fallback until `destroy()`, as before.
- With a `fallback`, the public key of an encapsulator is checked by the
  components when the encapsulator is created, as before. Without one, the
  runtime checks it as it does.
- The npm package is compiled to ES2022, which the sources are written in, not
  to ES2021, and says `"sideEffects": false` also in `esm/package.json`, where a
  bundler such as esbuild reads it. A bundle of it is now as small as one of the
  sources: minified with esbuild, the whole package is 21.6 KB, where it was
  24.3 KB, and an application which imports the package and uses nothing of it
  bundles nothing, where it bundled 10.6 KB. Each field of a class had become a
  call of `Object.defineProperty()`, and the private members of the classes were
  code which a bundler kept whatever the application used. The package needs a
  runtime which has the fields and the private methods of classes, as every
  runtime in its `engines` and every runtime which it is tested on does.

## Version 0.1.0

Released 2026-12-12

- `generateHybridKemKeyPair()` delegates key generation to the hybrid KEM of the
  Web Cryptography API, as an encapsulator and a decapsulator delegate the other
  operations: with the option `useWebCrypto` on the same terms, `"auto"`
  included. It generates an extractable key pair there and exports it as
  `raw-public` and `raw-seed`, and derives one from a random seed by the
  components as before if the runtime cannot. The functions of the components
  are then not called, as those of a decapsulator are not where the runtime has
  the hybrid KEM.

## Version 0.0.1

Released 2026-12-12

- Add the hybrid KEMs of
  [Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/#hybrid-kems):
  MLKEM768-X25519 (X-Wing), MLKEM768-P256 and MLKEM1024-P384, as
  draft-irtf-cfrg-concrete-hybrid-kems-04 defines them with the framework CG of
  draft-irtf-cfrg-hybrid-kems-12.
  - `generateHybridKemKeyPair`, `deriveHybridKemKeyPair`,
    `createHybridKemEncapsulator` and `createHybridKemDecapsulator` take the
    functions of the two components. The post-quantum component is not a part of
    the package: an application passes the functions of `@webpqc/mlkem`.
  - The functions of the traditional component tell which hybrid KEM it is:
    `deriveX25519KeyPair`, `createX25519Encapsulator` and
    `createX25519Decapsulator` make MLKEM768-X25519, those of P-256
    MLKEM768-P256, and those of P-384 MLKEM1024-P384. They are thin wrappers of
    X25519 and of ECDH of the Web Cryptography API.
  - `x25519` is X25519 of RFC 7748 in TypeScript, for the option `x25519`: it is
    used where the Web Cryptography API has no X25519, and only an application
    which imports it has it in its bundle. It is based on the one of hpke-js.
  - The option `useWebCrypto` is taken as in `@webpqc/mlkem`: the hybrid KEM of
    the runtime is used where it has one, except where Node.js prints an
    `ExperimentalWarning` for it with `"auto"`.
  - The options of a call are the object's own properties: `seed`, `x25519` and
    `useWebCrypto` which the options inherit, e.g. from `Object.prototype` which
    something else has polluted, are not taken for options of the caller, and a
    function of a traditional component is one only by a `hybrid` of its own.
    The function of the post-quantum component is given the `useWebCrypto` which
    the options have themselves, in an object without a prototype, and no
    options if they have none: not the options of the caller, as it may read
    what they inherit, which `@webpqc/mlkem` 3.1.0 does.
