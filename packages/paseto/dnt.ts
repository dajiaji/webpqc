import { buildNpmPackage } from "../../scripts/build_npm.ts";

await buildNpmPackage({
  // The npm package to build: "@webpqc/paseto".
  name: Deno.args[0],
  description:
    "PASETO for post-quantum cryptography: Version 5 (AES-256-CTR, HMAC-SHA384 and ML-DSA-87) and Version 6 (XChaCha20, BLAKE2b and ML-DSA-44), written in TypeScript for various JavaScript runtimes",
  keywords: [
    "paseto",
    "token",
    "v5",
    "v6",
    "ml-dsa",
    "xchacha20",
    "blake2b",
    "security",
    "pqc",
    "post-quantum",
  ],
  subpaths: ["v5", "v6", "claims"],
});
