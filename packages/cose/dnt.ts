import { buildNpmPackage } from "../../scripts/build_npm.ts";

await buildNpmPackage({
  name: "@webpqc/cose",
  description: "PQC signatures in TypeScript with COSE_Key, COSE_Sign1 and CWT",
  keywords: [
    "cose",
    "key",
    "sign1",
    "cwt",
    "akp",
    "rfc9964",
    "ml-dsa",
    "fn-dsa",
    "slh-dsa",
    "security",
    "pqc",
    "post-quantum",
  ],
  subpaths: ["key", "sign1", "cwt"],
  runtimeTests: {
    // All of test/runtimes/: the tests for the browsers and Cloudflare
    // Workers use the files next to their directories. The test for
    // Cloudflare Workers imports the built package by its path from the root
    // of the repository, which is as many directories above the copy as
    // above the sources.
    directories: ["."],
    // The bundles of the npm packages (see "bundle:cose" in the root
    // deno.json).
    generated: ["cose.js", "mldsa.js"],
    builtPackage: false,
  },
});
