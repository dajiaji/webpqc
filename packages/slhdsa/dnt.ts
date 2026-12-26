import { buildNpmPackage } from "../../scripts/build_npm.ts";

await buildNpmPackage({
  // The npm package to build: "@webpqc/slhdsa".
  name: Deno.args[0],
  description:
    "An SLH-DSA (NIST FIPS 205) implementation written in TypeScript for various JavaScript runtimes",
  keywords: [
    "slh-dsa",
    "slhdsa",
    "fips205",
    "sphincs+",
    "sphincsplus",
    "hash-based",
    "signature",
    "security",
    "pqc",
    "post-quantum",
  ],
});
