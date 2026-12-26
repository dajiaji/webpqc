# Changes

## Version 0.1.0

Released 2026-12-26

- **Breaking change:** `verifyCoseSign1`, `verifyCwt`, `decodeCoseSign1Header`
  and `decodeCwtHeader` reject a message of more than 1,048,576 octets (1 MiB)
  before it is copied or decoded. The new option `maxLength` gives another
  limit, or none with `Infinity`. A detached payload is not counted.
- `signCoseSign1` and `signCwt` check the headers and the claims as they are
  serialized, not the objects of the caller. A subclass of `Map` or a `Proxy` of
  an array which answered the checks in one way and the encoder in another had a
  message signed with "alg", "typ" or "crit" in the unprotected header, with an
  unsupported "crit", or with claims which were not checked. `verifyCoseSign1`
  and `verifyCwt` rejected such a message, and are not changed.

## Version 0.0.1

Released 2026-12-23

- Initial experimental release with AKP keys, COSE_Sign1 and signed CWTs.
- Require a protected CWT type by default and support explicit type checking for
  COSE_Sign1. Use `decodeCwtHeader` for unverified key lookup.
