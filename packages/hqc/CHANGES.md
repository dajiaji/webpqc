# Changes

## Version 1.0.0

Released 2026-12-26

- First stable release. The API now follows semantic versioning: a breaking
  change needs a new major version.
- Breaking change. All factories, including `derive*KeyPair`, require an
  explicit `fallback` while native support is unavailable. Pass the matching
  `hqc*KeyGen`, `hqc*Encap` or `hqc*Decap` value. Use `forceFallback: true` with
  it to always choose TypeScript. Passing `useWebCrypto` now rejects. Removed
  `HqcCreateOptions` and `WebCryptoOption`.
- The npm package is compiled to ES2022, which the sources are written in, not
  to ES2021, and says `"sideEffects": false` also in `esm/package.json`, where a
  bundler such as esbuild reads it. A bundle of it is now as small as one of the
  sources: minified with esbuild, the whole package is 25.3 KB, where it was
  30.9 KB, and an application which imports the package and uses nothing of it
  bundles nothing, where it bundled 18.0 KB. Each field of a class had become a
  call of `Object.defineProperty()`, and the private members of the classes were
  code which a bundler kept whatever the application used. The package needs a
  runtime which has the fields and the private methods of classes, as every
  runtime in its `engines` and every runtime which it is tested on does.

## Version 0.2.0

Released 2026-12-11

- `createHqc*Encapsulator()`, `createHqc*Decapsulator()` and
  `generateHqc*Decapsulator()` read the option `useWebCrypto` only if the
  options have it themselves. With an inherited one, e.g. from
  `Object.prototype`, a call with options which have none, such as `{}`, failed
  if the value was not valid.
- `encap()` reads the option `seed` only if the options have it themselves. An
  inherited one was taken for an option of the caller: with a `seed` which
  something else had put in `Object.prototype`, e.g. a merge of untrusted data
  which is vulnerable to prototype pollution, `encap({})` gave a ciphertext and
  a shared secret which whoever put it there could compute. `encap()` with no
  options was not affected.
- The instances which the operations of a parameter set share are not looked up
  in `Object.prototype`. With a member of the name of a parameter set there,
  e.g. `"HQC-3"`, every operation of the parameter set which had not been used
  yet failed.
- `decap()` and `encap()` check the length of the copy which they take of the
  ciphertext and of the seed, as the functions which take a key do. The length
  was checked before the copy only, and another thread can grow a buffer which
  is shared in between: the operation then failed with an error of the runtime,
  not with one about the length.
- Document that a seed of `encap()` is as secret as the shared secret, and must
  not be used again: a recipient of one encapsulation can compute the shared
  secret of every other one of the same seed.

## Version 0.1.0

Released 2026-12-04

- **Breaking change**: Make all the operations asynchronous, and let an
  encapsulator hold a public key and a decapsulator a private key, as
  `@webpqc/mlkem` does, so that the operations can be delegated to the Web
  Cryptography API when it supports HQC. `createHqc1()`, `createHqc3()`,
  `createHqc5()` and `HqcInterface` are removed.
  - Key generation is done by the functions `generateHqc*KeyPair()` and
    `deriveHqc*KeyPair(seed)`. The keys are the same: the private key is the
    32-octet seed.
  - `createHqc*Encapsulator(pk)` takes a public key, and
    `createHqc*Decapsulator(sk)` takes a private key. An invalid key is rejected
    there.
  - `generateHqc*Decapsulator()` generates a key pair and gives the public key
    and a decapsulator which holds the private key, for a key pair which is used
    once.
  - `encap(opts?)` and `decap(ct)` return a promise, and take no key. The seed
    of `encap` is given as `encap({ seed })`.
  - `destroy()` of a decapsulator erases the private key it holds.
  - What is not a `Uint8Array` is rejected.
- Add the option `useWebCrypto` (`"auto"` by default, `true` or `false`) to
  `createHqc*Encapsulator(pk, opts?)`, `createHqc*Decapsulator(sk, opts?)` and
  `generateHqc*Decapsulator(opts?)`, as `@webpqc/mlkem` has. It has no effect so
  far, as HQC is not specified for the Web Cryptography API: the TypeScript
  implementation always runs.
- Decode a key once for any number of operations: a decapsulator derives the key
  pair from the private key when it is created, not in every decapsulation,
  which takes about a quarter less time.
- Split the implementation into key generation, encapsulation and decapsulation,
  so that an application bundles only what it uses.

## Version 0.0.1

Released 2026-11-28

- Add HQC-1, HQC-3 and HQC-5 (HQC specifications v5.1).
