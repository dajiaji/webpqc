import { buildNpmPackage } from "../../scripts/build_npm.ts";

await buildNpmPackage({
  // The npm package to build: "@webpqc/mlkem" or "mlkem".
  name: Deno.args[0],
  description:
    "An ML-KEM/CRYSTALS-KYBER implementation written in TypeScript for various JavaScript runtimes",
  keywords: [
    "crystals-kyber",
    "ml-kem",
    "mlkem",
    "fips203",
    "kyber",
    "kem",
    "security",
    "encryption",
    "pqc",
    "post-quantum",
  ],
});
