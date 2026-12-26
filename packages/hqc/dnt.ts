import { buildNpmPackage } from "../../scripts/build_npm.ts";

await buildNpmPackage({
  // The npm package to build: "@webpqc/hqc".
  name: Deno.args[0],
  description:
    "An HQC (Hamming Quasi-Cyclic) implementation written in TypeScript for various JavaScript runtimes",
  keywords: [
    "hqc",
    "hqc-kem",
    "hamming-quasi-cyclic",
    "kem",
    "security",
    "encryption",
    "pqc",
    "post-quantum",
  ],
});
