import { buildNpmPackage } from "../../scripts/build_npm.ts";

await buildNpmPackage({
  // The npm package to build: "@webpqc/jose".
  name: Deno.args[0],
  description:
    "JOSE for post-quantum cryptography: JWK (AKP, RFC 9964) for ML-DSA, ML-KEM and SLH-DSA, and JWS and JWT with ML-DSA and SLH-DSA, written in TypeScript for various JavaScript runtimes",
  keywords: [
    "jose",
    "jwk",
    "jws",
    "jwt",
    "akp",
    "rfc9964",
    "ml-dsa",
    "ml-kem",
    "slh-dsa",
    "security",
    "pqc",
    "post-quantum",
  ],
  subpaths: ["jwk", "jws", "jwt"],
});
