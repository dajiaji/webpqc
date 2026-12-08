<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/hybridkem</h1>

<div align="center">
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_fastly.yml/badge.svg" alt="Fastly Compute CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
Post-quantum/traditional hybrid KEMs written in TypeScript: MLKEM768-X25519 (X-Wing), MLKEM768-P256 and MLKEM1024-P384.<br>
</div>
<p></p>

- ✅ The hybrid KEMs of
  [Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/#hybrid-kems):
  MLKEM768-X25519, MLKEM768-P256 and MLKEM1024-P384, as
  [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/)
  defines them with the framework of
  [draft-irtf-cfrg-hybrid-kems-12](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/12/).
  MLKEM768-X25519 is
  [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/10/).
- ✅ No dependencies. The post-quantum component is not a part of the package:
  an application passes the functions of [`@webpqc/mlkem`](../mlkem/), so that
  it has ML-KEM once, and of the parameter set which it uses only.
- ✅ Uses the Web Cryptography API: the hybrid KEM of the runtime where it has
  one, and its X25519 or ECDH otherwise. X25519 in TypeScript is there for the
  runtimes which have none, for the applications which ask for it.
- ✅ Tree-shaking friendly: an application bundles the hybrid KEM which it uses,
  and what it does with it, only.
- ✅ Passed all the test vectors of draft-irtf-cfrg-concrete-hybrid-kems-04
  (Appendix B).

> [!WARNING]
> The hybrid KEMs are defined by Internet-Drafts which are not finalized, and by
> a draft of the Web Cryptography API. The outputs of this package will change
> if they do.
>
> This package is at an early stage, and is not published yet. The API may
> change, and the implementation has not been audited.

## Usage

A hybrid KEM is made of the functions of its two components. The functions of
the traditional component, which are of this package, tell which hybrid KEM it
is: those of X25519 make MLKEM768-X25519.

```ts
import {
  createHybridKemDecapsulator,
  createHybridKemEncapsulator,
  createX25519Decapsulator,
  createX25519Encapsulator,
  deriveX25519KeyPair,
  generateHybridKemKeyPair,
} from "@webpqc/hybridkem";
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
} from "@webpqc/mlkem";

// A recipient generates a key pair. The private key is a 32-octet seed.
// deriveHybridKemKeyPair(seed, ...) derives a key pair deterministically.
const [pkR, skR] = await generateHybridKemKeyPair(
  deriveMlKem768KeyPair,
  deriveX25519KeyPair,
);

// A sender encapsulates to pkR.
const sender = await createHybridKemEncapsulator(
  pkR,
  createMlKem768Encapsulator,
  createX25519Encapsulator,
);
const [ct, ssS] = await sender.encap();

// The recipient decapsulates ct with skR.
const recipient = await createHybridKemDecapsulator(
  skR,
  createMlKem768Decapsulator,
  createX25519Decapsulator,
);
const ssR = await recipient.decap(ct);

// Erase the private key which the decapsulator holds.
recipient.destroy();

// ssS and ssR contain the same bytes
console.log(sender.alg); // "MLKEM768-X25519"
```

The encapsulator and the decapsulator have the name of the hybrid KEM as `alg`,
which is its name in the Web Cryptography API and the value of "alg" of its JWK.

## Hybrid KEMs

The functions of the two components have to be those of one row. Sizes are in
octets, and the shared secret is 32 octets in length:

| Hybrid KEM      | Post-quantum component (`@webpqc/mlkem`) | Traditional component                                                | Public key | Private key | Ciphertext |
| --------------- | ---------------------------------------- | -------------------------------------------------------------------- | ---------- | ----------- | ---------- |
| MLKEM768-X25519 | `*MlKem768*`                             | `deriveX25519KeyPair`, `createX25519Encapsulator`, `...Decapsulator` | 1216       | 32          | 1120       |
| MLKEM768-P256   | `*MlKem768*`                             | `deriveP256KeyPair`, `createP256Encapsulator`, `...Decapsulator`     | 1249       | 32          | 1153       |
| MLKEM1024-P384  | `*MlKem1024*`                            | `deriveP384KeyPair`, `createP384Encapsulator`, `...Decapsulator`     | 1665       | 32          | 1665       |

```ts
import {
  createHybridKemEncapsulator,
  createP384Encapsulator,
} from "@webpqc/hybridkem";
import { createMlKem1024Encapsulator } from "@webpqc/mlkem";

// MLKEM1024-P384
async function encap(pk: Uint8Array): Promise<[Uint8Array, Uint8Array]> {
  const sender = await createHybridKemEncapsulator(
    pk,
    createMlKem1024Encapsulator,
    createP384Encapsulator,
  );
  return await sender.encap();
}
```

The keys are in the formats of the Web Cryptography API: the public key is
`raw-public`, the public key of ML-KEM followed by the one of the traditional
component (a u-coordinate, or a point in the uncompressed form), and the private
key is `raw-seed`, the 32-octet seed which both key pairs are derived from. The
ciphertext is the one of ML-KEM followed by the ephemeral public key of the
traditional component.

The functions of a traditional component are components only, not KEMs to use by
themselves: what they give is the output of X25519 or of ECDH as it is, which
the hybrid KEM hashes with the shared secret of ML-KEM.

## X25519 in TypeScript

`createX25519Encapsulator`, `createX25519Decapsulator` and `deriveX25519KeyPair`
are thin wrappers of X25519 of the Web Cryptography API, and reject on a runtime
which has none, such as Fastly Compute. For such a runtime, pass `x25519`, which
is X25519 of [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html) in
TypeScript, as an option: it is used where the Web Cryptography API has no
X25519. Only an application which imports it has it in its bundle.

```ts
import {
  createHybridKemEncapsulator,
  createX25519Encapsulator,
  x25519,
} from "@webpqc/hybridkem";
import { createMlKem768Encapsulator } from "@webpqc/mlkem";

async function encap(pk: Uint8Array): Promise<[Uint8Array, Uint8Array]> {
  const sender = await createHybridKemEncapsulator(
    pk,
    createMlKem768Encapsulator,
    createX25519Encapsulator,
    { x25519 },
  );
  return await sender.encap();
}
```

There is no ECDH in TypeScript: MLKEM768-P256 and MLKEM1024-P384 need the Web
Cryptography API, and reject on a runtime which has no ECDH.

## Web Cryptography API

The option `useWebCrypto` is given to the hybrid KEM and to both of its
components, each of which takes it as its own package says (see
[`@webpqc/mlkem`](../mlkem/)):

| `useWebCrypto`     | The hybrid KEM                                                                      | X25519                                                              | ECDH (P-256, P-384) |
| ------------------ | ----------------------------------------------------------------------------------- | ------------------------------------------------------------------- | ------------------- |
| `"auto"` (default) | The one of the runtime, if it has one and does not warn of it. Otherwise components | The one of the runtime, or `x25519` if it has none, or else rejects | The one of runtime  |
| `true`             | The one of the runtime, if it has one. Otherwise the components                     | As above                                                            | As above            |
| `false`            | The components                                                                      | `x25519`, or rejects without it                                     | Rejects             |

- So far only Node.js has the hybrid KEMs, and it prints an
  `ExperimentalWarning` for them in some versions. `"auto"` does not use what
  warns: MLKEM768-X25519 of Node.js is used from 24.23.0 and 26.12.0, and
  MLKEM768-P256 and MLKEM1024-P384 are left to the components, which do not
  warn, in every version so far.
- The Web Cryptography API takes no seed for an encapsulation, so `encap` with
  the option `seed`, which is for tests, is done by the components.
- The private key of a component is not kept in JavaScript where the Web
  Cryptography API holds it: an ephemeral key of an encapsulation is generated
  there and is not extractable.
- A public key or a ciphertext whose X25519 part is a point of low order has a
  shared secret, as X25519 of RFC 7748 gives all zeros for it and neither draft
  has it rejected. The Web Cryptography API rejects it, so this package gives
  the zeros itself: the result is the same on every runtime and with every
  option.

## Bundle size

The post-quantum component aside, an application has what it uses of this
package. Sizes are in bytes, minified by `deno bundle --minify` (and with gzip):

| What the application does                       | This package only | With ML-KEM-768 of `@webpqc/mlkem` |
| ----------------------------------------------- | ----------------- | ---------------------------------- |
| ML-KEM-768 only, encapsulation (for comparison) | -                 | 16,024 (6,192)                     |
| MLKEM768-X25519, encapsulation                  | 11,882 (4,541)    | 27,864 (8,018)                     |
| MLKEM768-X25519, encapsulation, with `x25519`   | 13,345 (5,285)    | 29,337 (8,720)                     |
| MLKEM768-P256, encapsulation                    | 12,458 (4,664)    | -                                  |
| `x25519` only                                   | 1,441 (820)       | -                                  |
| Everything                                      | 20,554 (7,343)    | -                                  |

6,810 bytes of each are SHAKE256 and SHA3-256, which the hybrid KEMs hash with.
`@webpqc/mlkem` has the same code of its own, as the packages do not depend on
each other, so a bundle has it twice: gzip takes most of the second one away.

## Performance

A hybrid KEM takes about the time of its two components. Rough times in
milliseconds on a laptop (AMD Ryzen 9 6900HX), with the default options:

| Hybrid KEM (`encap` / `decap`)  | Node.js 26.14 | Deno 2.9  | Bun 1.4   |
| ------------------------------- | ------------- | --------- | --------- |
| MLKEM768-X25519                 | 0.4 / 0.3     | 0.4 / 0.3 | 0.2 / 0.2 |
| MLKEM768-X25519 with `x25519`\* | 1.5 / 0.8     | 0.8 / 0.5 | 1.0 / 0.6 |
| MLKEM768-P256                   | 0.4 / 0.3     | 1.0 / 0.4 | 0.2 / 0.2 |
| MLKEM1024-P384                  | 1.7 / 1.0     | 2.8 / 0.8 | 1.0 / 0.5 |

\* With `useWebCrypto: false`, so that X25519 and ML-KEM are in TypeScript.

## Limitations

- The private key is the 32-octet seed only. The expanded private keys of the
  components are not taken.
- MLKEM768-P256 and MLKEM1024-P384 need ECDH of the Web Cryptography API. To
  derive a public key from a seed, the private key is imported as extractable
  and its public part is taken out of its JWK, as not every runtime has
  `getPublicKey`: the runtime makes a string of the private key meanwhile, which
  JavaScript cannot erase.
- Firefox gives no JWK of such a private key. There the public key is found with
  ECDH with the base point, which gives its x-coordinate, and with a signature
  of ECDSA by the private key, which tells which of the two points of that
  x-coordinate it is. It takes a few milliseconds, several times as long as the
  JWK does, when a key pair is derived and when a decapsulator is created.
- `x25519` is written with `BigInt`, and JavaScript gives no guarantee about the
  execution time: side-channel resistance cannot be ensured in this language.
- What is not a hybrid KEM of the Web Cryptography API is not here: the hybrid
  KEMs of TLS and of HPKE which are not one of the three, and composite
  signatures.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
