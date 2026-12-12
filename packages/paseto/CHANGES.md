# Changes

## Version 0.0.1

Released 2026-12-12

- Add PASETO Version 5 and Version 6, the post-quantum versions of the
  specification of PASETO (v1.1.0), as `@webpqc/paseto/v5` and
  `@webpqc/paseto/v6`, which `@webpqc/paseto` also exports:
  - `createV5Encryptor` and `createV5Decryptor` for "v5.local" (AES-256-CTR and
    HMAC-SHA384, with keys derived by HKDF-SHA384, of the Web Cryptography API),
    and `createV6Encryptor` and `createV6Decryptor` for "v6.local" (XChaCha20
    and BLAKE2b, which the package has).
  - `createV5Signer` and `createV5Verifier` for "v5.public" (ML-DSA-87), and
    `createV6Signer` and `createV6Verifier` for "v6.public" (ML-DSA-44). The
    package has no ML-DSA: they are given the functions of the parameter set,
    e.g. the ones of `@webpqc/mldsa`, and reject the ones of another. The
    private key is the seed of 32 octets.
  - `decodeFooter`, which gives the footer of a token before it is
    authenticated, e.g. to choose the key.
- A key is a PASERK of the type `local`, `secret` or `public` of the version,
  which tells what it is for, e.g. `"k6.local.…"`: `encodeV5LocalKey`,
  `encodeV5SecretKey`, `encodeV5PublicKey`, `encodeV6LocalKey`,
  `encodeV6SecretKey` and `encodeV6PublicKey` make one out of octets. Octets
  alone, a key of the other version and a key of another type are rejected
  (Algorithm Lucidity of the specification). The other types of PASERK are not
  implemented.
- Add the claims as `@webpqc/paseto/claims`, which `@webpqc/paseto` also
  exports: `encryptClaims`, `decryptClaims`, `signClaims` and `verifyClaims`,
  for an encryptor, a decryptor, a signer or a verifier of either version. The
  registered claims have to be of their types. Claims which have no "exp" are
  given the one of the option `expiresIn`, 1 hour by default, and a token which
  has no "exp" is rejected, unless the option `nonExpiring` is true. "exp",
  "nbf" and "iat" are checked against the current time, or the option `now`,
  allowed the option `clockTolerance`, and "iss", "sub", "aud" and "jti" have to
  be the options `issuer`, `subject`, `audience` and `tokenId`, if they are
  given. Claims which have, at any depth, a member named `"__proto__"`, a lone
  surrogate, or two members of one name are rejected. The claims of a token are
  given as objects without a prototype.
