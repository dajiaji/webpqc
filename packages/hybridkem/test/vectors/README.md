# Test vectors

The test vectors in this directory are the ones of
[draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/),
Appendix B ("Test Vectors"), taken out of the text of the Internet-Draft: the
values are as they are there, with the lines of each joined.

| File                   | Section of the draft | Vectors |
| ---------------------- | -------------------- | ------- |
| `MLKEM768-P256.json`   | B.1                  | 10      |
| `MLKEM768-X25519.json` | B.2                  | 10      |
| `MLKEM1024-P384.json`  | B.3                  | 10      |

Each file has the name of the hybrid KEM (`name`), where the vectors are from
(`source`) and the vectors (`vectors`), whose fields are those of the draft, in
hexadecimal:

| Field                  | Meaning                                                           |
| ---------------------- | ----------------------------------------------------------------- |
| `seed`                 | The seed which the key pair is derived from (32 octets)           |
| `randomness`           | The randomness of the encapsulation: of ML-KEM, then of the other |
| `encapsulation_key`    | The public key: of ML-KEM, then of the traditional component      |
| `decapsulation_key`    | The private key, which is the seed                                |
| `decapsulation_key_pq` | The private key of ML-KEM: its 64-octet seed                      |
| `decapsulation_key_t`  | The private key of the traditional component: a scalar            |
| `ciphertext`           | The ciphertext: of ML-KEM, then of the traditional component      |
| `shared_secret`        | The shared secret (32 octets)                                     |

They are used by `test/hybridkem.test.ts`, and by `test/xdh.test.ts` and
`test/ecdh.test.ts` for the parts of the traditional components. The test
servers of `test/runtimes/` have the eighth vector of each hybrid KEM, with
SHA-256 of its public key and of its ciphertext in place of them.
