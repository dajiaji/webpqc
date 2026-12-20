# Changes

## Unreleased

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
