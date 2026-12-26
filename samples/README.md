# Samples

Each directory is a small application which uses the packages of webpqc as they
are published. Its `main.ts` is the same file for Node.js, Deno and Bun: it runs
one scenario from the keys to the result, checks the result, and fails if it is
not the expected one.

| Sample                    | Packages                             | What it does                                                           |
| ------------------------- | ------------------------------------ | ---------------------------------------------------------------------- |
| [mlkem](./mlkem/)         | `@webpqc/mlkem`                      | Key encapsulation with ML-KEM-768.                                     |
| [mldsa](./mldsa/)         | `@webpqc/mldsa`                      | Signatures with ML-DSA-65.                                             |
| [slhdsa](./slhdsa/)       | `@webpqc/slhdsa`                     | Signatures with SLH-DSA-SHA2-128f.                                     |
| [fndsa](./fndsa/)         | `@webpqc/fndsa`                      | Signatures with FN-DSA-512.                                            |
| [hqc](./hqc/)             | `@webpqc/hqc`                        | Key encapsulation with HQC-3.                                          |
| [hybridkem](./hybridkem/) | `@webpqc/hybridkem`, `@webpqc/mlkem` | Key encapsulation with X-Wing (ML-KEM-768 and X25519).                 |
| [jose](./jose/)           | `@webpqc/jose`, `@webpqc/mldsa`      | A JWT signed with ML-DSA-65, whose key is found as a JWK by its "kid". |
| [cose](./cose/)           | `@webpqc/cose`, `@webpqc/mldsa`      | A CWT signed with ML-DSA-65, whose key is a COSE_Key.                  |
| [paseto](./paseto/)       | `@webpqc/paseto`, `@webpqc/mldsa`    | PASETO Version 6 tokens: encrypted, and signed with ML-DSA-44.         |

## Running a sample

A sample depends on nothing outside its directory: copy the directory, or run it
where it is.

```sh
cd samples/mldsa

# Node.js 22.18 or later, which runs TypeScript directly
npm install
node main.ts

# Deno
deno run main.ts

# Bun
bun install
bun main.ts
```

Node.js and Bun take the packages from npm, as `package.json` says, and Deno
takes them from JSR, as `deno.json` says. Inside this repository, Deno warns
that the `deno.json` of the sample is not a member of the workspace: the sample
is not one on purpose, so that it uses the published packages and not the
sources.

The samples are written for the latest published versions. On the main branch,
the README of a package may describe changes which are not published yet.

## For maintainers

`deno task test:samples` runs every sample on the three runtimes, each in a
directory of its own outside the repository, and checks that the `package.json`
and the `deno.json` of a sample ask for the same packages in the same ranges.
`deno task test:samples --runtime=node,bun mldsa jose` runs some of them.

- The ranges are `^` ranges from the version which the sample was written for. A
  range needs a change only when a release is not in it any more: a new major
  version, or a new minor version of a `0.x` package. Then the sample is updated
  with the range, in `package.json` and in `deno.json`.
- Deno does not take a version which was published less than 24 hours ago (its
  minimum dependency age). Until then `deno task test:samples` does not run on
  Deno a sample which needs that version: it lists the sample as not run, and
  does not fail. Run it again a day after the release, or wait for the weekly
  run of the CI.
- No lock file is tracked. The packages of webpqc depend on no other package,
  and a sample has to run with the latest version which its ranges allow.
