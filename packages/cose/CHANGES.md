# Changes

## Version 0.1.0

Unreleased

- Initial experimental release with AKP keys, COSE_Sign1 and signed CWTs.
- Require a protected CWT type by default and support explicit type checking for
  COSE_Sign1. Use `decodeCwtHeader` for unverified key lookup.
