import { buildNpmPackage } from "../../scripts/build_npm.ts";

await buildNpmPackage({
  // The npm package to build: "@webpqc/hybridkem".
  name: Deno.args[0],
  description:
    "Post-quantum/traditional hybrid KEMs (MLKEM768-X25519 (X-Wing), MLKEM768-P256 and MLKEM1024-P384) written in TypeScript for various JavaScript runtimes",
  keywords: [
    "hybrid-kem",
    "kem",
    "x-wing",
    "xwing",
    "mlkem768-x25519",
    "mlkem768-p256",
    "mlkem1024-p384",
    "ml-kem",
    "x25519",
    "security",
    "pqc",
    "post-quantum",
  ],
  // The post-quantum component in the tests.
  testPackages: ["@webpqc/mlkem"],
});
