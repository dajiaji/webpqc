# Test vectors

`v5.json` and `v6.json` are the test vectors of PASETO Version 5 and Version 6,
as they are in
[paseto-standard/test-vectors](https://github.com/paseto-standard/test-vectors)
at the commit `ab6a5cc6cb5ce3a833051e299a9e4e60db426699` ("Fix #23",
2026-12-11), which makes every payload of a token to be accepted a JSON object.
They are for the specification of PASETO v1.1.0
([paseto-standard/paseto-spec](https://github.com/paseto-standard/paseto-spec/tree/v1.1.0)).

The files in `paserk/` are the test vectors of PASERK for the types which the
package has, `local`, `secret` and `public` of `k5` and `k6`, as they are in
`PASERK/` of the same repository at the same commit. They are for the
specification of PASERK v1.1.0
([paseto-standard/paserk](https://github.com/paseto-standard/paserk/tree/v1.1.0)).

They are not changed here: update them by copying the files again.

## License

The test vectors are licensed under the ISC License:

```
ISC License

Copyright (c) 2021
Paragon Initiative Enterprises <security at paragonie dot com>

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```
