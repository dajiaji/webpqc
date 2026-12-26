# Changes

## Version 1.0.0

Released 2026-12-26

- First stable release. The API now follows semantic versioning: a breaking
  change needs a new major version.
- Reject the removed `useWebCrypto` option. Report invalid keys and failed
  signature operations separately from unavailable native support.
- Breaking change. Key generation, signing and verification now use only Web
  Crypto by default. Replace `useWebCrypto`, `SlhDsaCreateOptions` and
  `WebCryptoOption` with the per-operation `fallback` and `forceFallback`
  options. Each parameter set exports three independent fallbacks, e.g.
  `slhDsaShake128fKeyGen`, `slhDsaShake128fSign` and `slhDsaShake128fVerify`.
  Applications that omit them can bundle just the native operations.
- `deriveSlhDsa*KeyPair(seed)` always runs in TypeScript. Its 3n-byte seed does
  not contain the public root required by Web Crypto's 4n-byte private key
  format. Signing with `seed` or `deterministic: true` requires a signing
  fallback. The signer checks the first native signature against the public key
  embedded in the private key. Without a fallback the runtime must also support
  verification for that check.
- Add the six parameter sets with SHA2: `SLH-DSA-SHA2-128s`,
  `SLH-DSA-SHA2-128f`, `SLH-DSA-SHA2-192s`, `SLH-DSA-SHA2-192f`,
  `SLH-DSA-SHA2-256s` and `SLH-DSA-SHA2-256f`. Each has the four functions which
  a parameter set with SHAKE has, e.g. `generateSlhDsaSha2128sKeyPair()`,
  `deriveSlhDsaSha2128sKeyPair()`, `createSlhDsaSha2128sSigner()` and
  `createSlhDsaSha2128sVerifier()`, with the same options, and the same sizes of
  the keys and the signatures. They are delegated to the Web Cryptography API as
  the ones with SHAKE are. SHA-256 and SHA-512 are implemented in the package,
  as the ones of the Web Cryptography API are asynchronous: an application
  bundles them only if it uses a parameter set with SHA2, and SHA-512 only for
  the security categories 3 and 5. Nothing changes in the parameter sets with
  SHAKE.
- The npm build targets ES2022, preserves native private fields, and declares
  `sideEffects: false` in `esm/package.json`. For SLH-DSA-SHAKE-128f, esbuild
  minifies the verifier to 3,851 bytes alone or 16,000 bytes with its fallback.

## Version 0.3.0

Released 2026-12-11

- `sign()` reads the options `seed`, `context` and `deterministic` only if the
  options have them themselves, and `verify()` the option `context`. An
  inherited one was taken for an option of the caller: with a `seed` which
  something else had put in `Object.prototype`, e.g. a merge of untrusted data
  which is vulnerable to prototype pollution, `sign(msg, {})` signed with
  randomness which whoever put it there knew, with a `deterministic` it signed
  deterministically, and with a `context` a signature was made, or accepted, for
  a context which the caller did not give. A call with no options was not
  affected, but for one which is delegated to the Web Cryptography API: see
  below.
- A signer and a verifier give the Web Cryptography API no context which the
  parameters of `sign` and `verify` would inherit. It reads their members as
  properties, inherited ones as well, and the parameters of a call with no
  context were a plain object: with a `context` in `Object.prototype`, whatever
  the options of the call, and with none, on a runtime which has SLH-DSA, such
  as Deno, `sign(msg)` signed for that context and `verify()` accepted a
  signature for it. The parameters now have no prototype, and the context as a
  member of their own, an empty one as well.
- `generateSlhDsa*KeyPair()`, `createSlhDsa*Signer()` and
  `createSlhDsa*Verifier()` read the option `useWebCrypto` in the same way. With
  an inherited one, a call with options which have none, such as `{}`, failed if
  the value was not valid, and otherwise delegated to the Web Cryptography API,
  or did not, against the default.
- `generateSlhDsa*KeyPair()` delegates key generation to the Web Cryptography
  API, as a signer and a verifier delegate their operations: by the option
  `useWebCrypto`, which `generateSlhDsa*KeyPair(opts?)` now takes, and by
  default where the runtime has SLH-DSA, except on Node.js. The TypeScript
  implementation always generated the key pair. It still does if the native one
  gives a private key which does not end with the public key.
- Delegate signing and verification with a context string to the native SLH-DSA
  as without one, as `@webpqc/mldsa` does. A verifier did not delegate
  verification with a context string, and a signer verified each native
  signature which has one, in case the runtime ignored the context string:
  handling it correctly is up to the runtime. A signer still verifies the first
  native signature, for the private key, and a verifier still verifies again
  what the native one rejects. If the native one fails with a context string, it
  is still used without one.
- A verifier verifies the octets which the signature has. Where it is not
  delegated to the native SLH-DSA, `verify()` called `subarray()` of the
  signature which it was given: for a subclass of `Uint8Array` which overrides
  it, or a `Uint8Array` whose `constructor` has another species, the randomizer
  `R` was taken from what that returned, so `verify()` resolved to `true` for a
  signature whose octets are not valid. The signature is copied first, as in
  `@webpqc/mldsa`.
- A signer signs a copy of the message. Where it is not delegated to the native
  SLH-DSA, the message was read twice, for the randomizer `R` and for the
  message digest: if it is on a `SharedArrayBuffer` which another thread writes
  to, the signature could have `R` of one message and the digest of another one,
  which who knows `R` can choose with `deterministic: true` or a `seed`. `seed`
  is copied as well, and the copy is erased afterwards.
- `sign()` and `verify()` read their options before they validate the arguments.
  A getter of the options, which is code of the caller, ran after the
  validation: it could detach the message, which was then signed or verified as
  an empty one where it is not delegated to the native SLH-DSA, or destroy the
  signer, which then computed a signature with the erased key until the check of
  the private key rejected it.
- `sign()` rejects `deterministic` which is not a boolean. Any other truthy
  value, such as `"false"`, selected the deterministic variant.

## Version 0.2.0

Released 2026-12-05

- Add `alg` to a signer and a verifier: the name of their algorithm, which is
  the one of the parameter set, e.g. "SLH-DSA-SHAKE-128s", and the name of the
  algorithm in the Web Cryptography API. It is read-only.
- A signer gives access to nothing but `alg`, `sign()` and `destroy()`. The
  object which the functions `create*Signer` return held the implementation as
  properties: who was given a signer could read the private key which it holds,
  e.g. with the internal method `_privateKey()`, which is removed, or by
  replacing a method which handles the key, and keep a copy after `destroy()`.
- Separate key generation from the signer, so that an application which only
  generates key pairs does not bundle the code for signing. Nothing changes in
  the API, the keys or the signatures.

## Version 0.1.0

Released 2026-12-04

- **Breaking:** A signer and a verifier hold a key, and all the operations are
  asynchronous, so that they can be delegated to the Web Cryptography API.
  - Key generation is done by the functions `generateSlhDsaShake*KeyPair()` and
    `deriveSlhDsaShake*KeyPair(seed)`, which replace `generateKeyPair()` and
    `deriveKeyPair(seed)` of the signer.
  - `createSlhDsaShake*Signer(sk)` takes the private key, and
    `createSlhDsaShake*Verifier(pk)` takes the public key. They reject for a key
    of an incorrect length.
  - `sign(msg, opts?)` and `verify(sig, msg, opts?)` take no key, and return a
    promise.
  - Add `destroy()` to the signer, which erases the private key which it holds.
- Delegate signing and verification to the native SLH-DSA of the Web
  Cryptography API when the runtime has it, and fall back to the TypeScript
  implementation otherwise. `createSlhDsaShake*Signer(sk, opts?)` and
  `createSlhDsaShake*Verifier(pk, opts?)` take the option `useWebCrypto`
  (`"auto"` by default, `true` or `false`).

## Version 0.0.1

Released 2026-11-29

- Add SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-192s,
  SLH-DSA-SHAKE-192f, SLH-DSA-SHAKE-256s and SLH-DSA-SHAKE-256f (NIST FIPS 205).
