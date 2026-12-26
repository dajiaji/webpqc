import { buildNpmPackage } from "../../scripts/build_npm.ts";

await buildNpmPackage({
  // The npm package to build: "@webpqc/mldsa".
  name: Deno.args[0],
  description:
    "An ML-DSA (NIST FIPS 204) implementation written in TypeScript for various JavaScript runtimes",
  keywords: [
    "ml-dsa",
    "mldsa",
    "fips204",
    "crystals-dilithium",
    "dilithium",
    "signature",
    "security",
    "pqc",
    "post-quantum",
  ],
});
