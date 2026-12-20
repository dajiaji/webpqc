# Changes

## Unreleased

- A signer and a verifier which delegate to the Web Cryptography API no longer
  decode the key in TypeScript when they are created. Expanding a seed and
  decoding the result, or decoding a public key with its matrix, was most of
  what `createMlDsa*Signer()` and `createMlDsa*Verifier()` took, and a signer or
  a verifier whose operations the runtime does needs none of it: on Node.js 26,
  `createMlDsa65Verifier()` takes about 20 µs instead of 340 µs, and
  `createMlDsa65Signer()` about 150 µs instead of 1 ms. The key is decoded when
  the signer or the verifier first does an operation by itself, i.e. the first
  signature with a `seed`, the first signature which the runtime rejects, or the
  first call which the runtime fails, which takes that much longer. Until then,
  and until `destroy()`, a signer holds the seed and not the key which it
  expands to. Nothing changes where the runtime has no ML-DSA, with
  `useWebCrypto: false`, or for a private key in the expanded form.
- `createMlDsa*Signer()` of a seed, where the TypeScript implementation holds
  the key, no longer encodes the private key which the seed expands to only to
  decode it, which expanded the matrix A twice: on Node.js 26,
  `createMlDsa65Signer()` with `useWebCrypto: false` takes about 520 µs instead
  of 870 µs. The signatures are the same.
- The npm package is compiled to ES2022, which the sources are written in, not
  to ES2021, no longer replaces `globalThis` with a proxy of the build tool, and
  says `"sideEffects": false` also in `esm/package.json`, where a bundler such
  as esbuild reads it. A bundle of it is now as small as one of the sources:
  minified with esbuild, the whole package is 23.6 KB, where it was 30.0 KB, and
  an application which imports the package and uses nothing of it bundles
  nothing, where it bundled 18.0 KB. Each field of a class had become a call of
  `Object.defineProperty()`, and the private members of the classes were code
  which a bundler kept whatever the application used. The package needs a
  runtime which has the fields and the private methods of classes, as every
  runtime in its `engines` and every runtime which it is tested on does.

## Version 0.3.0

Released 2026-12-11

- `sign()` reads the options `seed` and `context` only if the options have them
  themselves, and `verify()` the option `context`. An inherited one was taken
  for an option of the caller: with a `seed` which something else had put in
  `Object.prototype`, e.g. a merge of untrusted data which is vulnerable to
  prototype pollution, `sign(msg, {})` signed with randomness which whoever put
  it there knew, and with a `context` a signature was made, or accepted, for a
  context which the caller did not give. A call with no options was not
  affected, but for one which is delegated to the Web Cryptography API: see
  below.
- A signer and a verifier give the Web Cryptography API no context which the
  parameters of `sign` and `verify` would inherit. It reads their members as
  properties, inherited ones as well, and the parameters of a call with no
  context were a plain object: with a `context` in `Object.prototype`, whatever
  the options of the call, and with none, on a runtime whose ML-DSA takes a
  context, such as Node.js, `sign(msg)` signed for that context and `verify()`
  accepted a signature for it, and on one whose ML-DSA takes none, such as Deno,
  the call failed and the signer or the verifier no longer delegated. The
  parameters now have no prototype, and the context as a member of their own, an
  empty one as well: Node.js 25 reads an inherited `context` also for parameters
  which have no prototype and no context.
- `generateMlDsa*KeyPair()`, `createMlDsa*Signer()` and `createMlDsa*Verifier()`
  read the option `useWebCrypto` in the same way. With an inherited one, a call
  with options which have none, such as `{}`, failed if the value was not valid,
  and otherwise delegated to the Web Cryptography API, or did not, against the
  default.
- `generateMlDsa*KeyPair()` delegates key generation to the Web Cryptography
  API, as a signer and a verifier delegate their operations: by the option
  `useWebCrypto`, which `generateMlDsa*KeyPair(opts?)` now takes, and by default
  where the runtime has ML-DSA. The TypeScript implementation always generated
  the key pair.
- A verifier gives access to nothing but `alg` and `verify()`. The object which
  the functions `create*Verifier` return was the implementation, which has what
  a signer and key generation use as well: the prototype which they inherit
  from, and the instances of the hash. Who had a verifier, which anyone can
  create, could replace a method of them which is given a private key, such as
  the one which hashes it, and read the private key of a signer which it was
  only given to sign with (signing with a `seed` is not delegated to the native
  ML-DSA), or of a key pair which is generated afterwards. It completes what
  0.2.0 did for a signer.
- `sign()` and `verify()` read their options before they validate the arguments.
  A getter of the options, which is code of the caller, ran after the
  validation: it could destroy the signer, and `sign()` resolved to a signature
  which was computed with the erased key, instead of rejecting, or detach the
  message, which was then signed or verified as an empty one where it is not
  delegated to the native ML-DSA.
- Reject a `Uint8Array` whose buffer is detached, e.g. transferred to a worker,
  or which is out of the bounds of a buffer which was resized. It has no octets
  to read any more, and was handled as an empty input: a message was signed or
  verified as an empty one where it is not delegated to the native ML-DSA, and
  rejected where it is.

## Version 0.2.0

Released 2026-12-05

- Fix the option `useWebCrypto: "auto"` (default) not delegating to the native
  ML-DSA on LLRT and Cloudflare Workers, which were taken for a version of
  Node.js which prints an `ExperimentalWarning`.
- Add `alg` to a signer and a verifier: the name of their algorithm, e.g.
  "ML-DSA-65", which is the name of the algorithm in the Web Cryptography API
  and the value of "alg" in JOSE (RFC 9964). It is read-only.
- A signer gives access to nothing but `alg`, `sign()` and `destroy()`. The
  object which the functions `create*Signer` return held the implementation as
  properties: who was given a signer could read the private key which it holds,
  e.g. with the internal method `_keyMaterial()`, which is removed, or by
  replacing a method which handles the key, and keep a copy after `destroy()`.
- Separate key generation from the signer, so that an application which only
  generates key pairs does not bundle the code for signing. Nothing changes in
  the API, the keys or the signatures.

## Version 0.1.0

Released 2026-12-03

- **Breaking change**: Make all the operations asynchronous, and let a signer
  hold a private key and a verifier a public key, so that the operations can be
  delegated to the Web Cryptography API when it supports ML-DSA.
  - Key generation is done by the functions `generateMlDsa*KeyPair()` and
    `deriveMlDsa*KeyPair(seed)`, not by a signer.
  - The private key is the 32-octet seed of FIPS 204, not the expanded form.
    `expandMlDsa*PrivateKey(seed)` gives the expanded form.
  - `createMlDsa*Signer(sk)` takes a private key, a seed or the expanded form,
    and `createMlDsa*Verifier(pk)` takes a public key. An invalid key is
    rejected there.
  - `sign(msg, opts?)` and `verify(sig, msg, opts?)` return a promise, and take
    no key.
  - Add `destroy()` to a signer, which erases the private key it holds.
- Delegate signing and verification to the native ML-DSA of the Web Cryptography
  API when the runtime has it, and fall back to the TypeScript implementation
  otherwise. `createMlDsa*Signer(sk, opts?)` and
  `createMlDsa*Verifier(pk, opts?)` take the option `useWebCrypto` (`"auto"` by
  default, `true` or `false`).

## Version 0.0.1

Released 2026-11-28

- Add ML-DSA-44, ML-DSA-65 and ML-DSA-87 (NIST FIPS 204).
