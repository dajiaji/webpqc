import { buildNpmPackage } from "../../scripts/build_npm.ts";

await buildNpmPackage({
  // The npm package to build: "@webpqc/fndsa".
  name: Deno.args[0],
  description:
    "An experimental FN-DSA (Falcon) implementation written in TypeScript for various JavaScript runtimes",
  keywords: [
    "fn-dsa",
    "fndsa",
    "fips206",
    "falcon",
    "signature",
    "security",
    "pqc",
    "post-quantum",
  ],
});
