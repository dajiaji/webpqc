// Checks that an application bundles only what it uses of the package.
//
// Each file in ./entries is an application which uses one thing. It is
// bundled and minified with `deno bundle`, and the bundle is searched for
// what tells the parts of the package apart. It is not one of the tests which
// dnt runs on Node.js (test/*.test.ts), as it runs Deno.

import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

/**
 * The parts of the package, by a string which only the part has in a bundle
 * which is minified: a message, or a name or a number which a minifier does
 * not change.
 */
const PARTS = {
  /** src/errors.ts */
  error: "PasetoError",
  /** `sizeOfBytes` of src/bytes.ts */
  bytes: "toStringTag",
  /** src/base64url/encode.ts, which makes a string of the characters. */
  encoder: "TextDecoder()",
  /** `splitToken` of src/token/read.ts */
  splitter: "three or four parts",
  /** src/base64url/decode.ts: the test for a character of "A" to "Z". */
  decoder: "-91)>>31",
  /** src/key/read.ts, which reads a key. */
  keyReader: "must be a PASERK",
  /** src/key/write.ts, which makes a key out of octets. */
  keyWriter: "} must be a Uint8Array of",
  /** `partsOf` of src/token/read.ts */
  reader: "token must be in base64url",
  /** src/token/footer.ts */
  footer: "footer must be in base64url",
  /** src/local/encryptor.ts */
  encryptor: "encryptor is destroyed",
  /** The nonce of a token of "local", in src/local/encryptor.ts */
  random: "getRandomValues",
  /** src/local/decryptor.ts */
  decryptor: "not authentic",
  /** src/public/signer.ts */
  signer: "signer is destroyed",
  /** src/public/verifier.ts */
  verifier: "signature is not valid",
  /** src/v5/local.ts: HKDF-SHA384, AES-256-CTR and HMAC-SHA384. */
  v5Local: "HKDF",
  /** src/v6/blake2b.ts: the permutations of a round. */
  blake2b: "ea489fd61c02b753",
  /** src/v6/xchacha20.ts: the first constant, "expa". */
  xchacha20: "1634760805",
  /** The header of a token of Version 5. */
  v5: '"v5"',
  /** The header of a token of Version 6. */
  v6: '"v6"',
  /** The parameter set of "v5.public". */
  mlDsa87: '"ML-DSA-87"',
  /** The parameter set of "v6.public". */
  mlDsa44: '"ML-DSA-44"',
  /** src/claims/check.ts, and src/claims/datetime.ts */
  claims: "must be a DateTime",
  /** src/claims/write.ts */
  claimsWriter: "claims must be an object",
  /** src/claims/read.ts */
  claimsReader: "clockTolerance must",
  /** src/json/parse.ts, and src/json/duplicate.ts */
  jsonReader: "no two members",
} as const;

type Part = keyof typeof PARTS;

interface Entry {
  /** The name of the file in ./entries, without the extension. */
  name: string;
  /** The parts which the application uses, and no others. */
  parts: Part[];
  /**
   * The size which the bundle must not exceed, in bytes: about 15% over what
   * it is. Raise it only for a change which is meant to add to the bundle.
   */
  maxSize: number;
}

/** What takes a key, which it reads and does not make. */
const KEY: Part[] = ["error", "decoder", "keyReader"];
/** What makes a key out of octets, and does not read one. */
const KEY_WRITER: Part[] = ["error", "bytes", "encoder", "keyWriter"];
/** What makes a token. */
const WRITER: Part[] = [...KEY, "bytes", "encoder"];
/** What reads a token. */
const READER: Part[] = [...KEY, "bytes", "splitter", "reader"];
/** What encrypts. */
const ENCRYPTOR: Part[] = [...WRITER, "encryptor", "random"];
/** What decrypts. */
const DECRYPTOR: Part[] = [...READER, "decryptor"];
/** What signs. */
const SIGNER: Part[] = [...WRITER, "signer"];
/** What verifies. */
const VERIFIER: Part[] = [...READER, "verifier"];
/** The symmetric algorithms of Version 5, which are the ones of the runtime. */
const V5_LOCAL: Part[] = ["v5", "v5Local"];
/** The symmetric algorithms of Version 6, which are the ones of the package. */
const V6_LOCAL: Part[] = ["v6", "blake2b", "xchacha20"];
/** What writes the claims. */
const CLAIMS_WRITER: Part[] = ["error", "claims", "claimsWriter"];
/** What reads the claims. */
const CLAIMS_READER: Part[] = ["error", "claims", "claimsReader", "jsonReader"];

const ENTRIES: Entry[] = [
  {
    name: "v5Encryptor",
    parts: [...ENCRYPTOR, ...V5_LOCAL],
    maxSize: 4450,
  },
  {
    name: "v5Decryptor",
    parts: [...DECRYPTOR, ...V5_LOCAL],
    maxSize: 5350,
  },
  {
    // BLAKE2b and XChaCha20 are of the package.
    name: "v6Encryptor",
    parts: [...ENCRYPTOR, ...V6_LOCAL],
    maxSize: 7050,
  },
  {
    name: "v6Decryptor",
    parts: [...DECRYPTOR, ...V6_LOCAL],
    maxSize: 7950,
  },
  {
    // Nothing of ML-DSA but the name of the parameter set: the application
    // gives the functions. Nothing of "local" either.
    name: "v5Signer",
    parts: [...SIGNER, "v5", "mlDsa87"],
    maxSize: 3650,
  },
  {
    name: "v5Verifier",
    parts: [...VERIFIER, "v5", "mlDsa87"],
    maxSize: 4050,
  },
  {
    name: "v6Signer",
    parts: [...SIGNER, "v6", "mlDsa44"],
    maxSize: 3650,
  },
  {
    name: "v6Verifier",
    parts: [...VERIFIER, "v6", "mlDsa44"],
    maxSize: 4050,
  },
  {
    // What makes a key has nothing of what takes one, nor of a token.
    name: "v6LocalKey",
    parts: [...KEY_WRITER, "v6"],
    maxSize: 1200,
  },
  {
    name: "v5PublicKey",
    parts: [...KEY_WRITER, "v5"],
    maxSize: 1200,
  },
  {
    // No version, no purpose, no key, and nothing which authenticates.
    name: "decodeFooter",
    parts: ["error", "splitter", "decoder", "footer"],
    maxSize: 1650,
  },
  {
    // No version: the encryptor is the one of the application.
    name: "encryptClaims",
    parts: CLAIMS_WRITER,
    maxSize: 2900,
  },
  {
    name: "signClaims",
    parts: CLAIMS_WRITER,
    maxSize: 2900,
  },
  {
    name: "decryptClaims",
    parts: CLAIMS_READER,
    maxSize: 4400,
  },
  {
    name: "verifyClaims",
    parts: CLAIMS_READER,
    maxSize: 4400,
  },
  {
    // createV5Encryptor and encryptClaims.
    name: "v5ClaimsEncryptor",
    parts: [...new Set([...ENCRYPTOR, ...V5_LOCAL, ...CLAIMS_WRITER])],
    maxSize: 7150,
  },
  {
    // createV6Verifier and verifyClaims.
    name: "v6ClaimsVerifier",
    parts: [
      ...new Set([...VERIFIER, "v6", "mlDsa44", ...CLAIMS_READER]),
    ] as Part[],
    maxSize: 8200,
  },
  {
    // "@webpqc/paseto/v5": nothing of Version 6, nor of the claims.
    name: "subpathV5",
    parts: [
      ...new Set([
        ...ENCRYPTOR,
        ...DECRYPTOR,
        ...SIGNER,
        ...VERIFIER,
        ...KEY_WRITER,
        ...V5_LOCAL,
        "mlDsa87",
        "footer",
      ]),
    ] as Part[],
    maxSize: 8650,
  },
  {
    // "@webpqc/paseto/v6": nothing of Version 5, nor of the claims.
    name: "subpathV6",
    parts: [
      ...new Set([
        ...ENCRYPTOR,
        ...DECRYPTOR,
        ...SIGNER,
        ...VERIFIER,
        ...KEY_WRITER,
        ...V6_LOCAL,
        "mlDsa44",
        "footer",
      ]),
    ] as Part[],
    maxSize: 11350,
  },
  {
    // "@webpqc/paseto/claims": nothing of a version.
    name: "subpathClaims",
    parts: [...new Set([...CLAIMS_WRITER, ...CLAIMS_READER])],
    maxSize: 5600,
  },
];

/** The size which the whole package must not exceed, in bytes. */
const MAX_SIZE = 18850;

/** Bundles and minifies an application in ./entries. */
async function bundle(name: string): Promise<string> {
  const { success, stdout, stderr } = await new Deno.Command("deno", {
    args: [
      "bundle",
      "--minify",
      "--platform",
      "browser",
      `${import.meta.dirname}/entries/${name}.ts`,
    ],
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (!success) {
    throw new Error(new TextDecoder().decode(stderr));
  }
  return new TextDecoder().decode(stdout).trim();
}

describe("Tree shaking", () => {
  it("should leave nothing of the package which is imported for nothing", async () => {
    // No module of the package does anything when it is loaded.
    assertEquals(await bundle("none"), "");
  });

  ENTRIES.forEach((entry) =>
    describe(entry.name, () => {
      it("should bundle only what it uses", async () => {
        const code = await bundle(entry.name);

        for (const [part, marker] of Object.entries(PARTS)) {
          assertEquals(
            code.includes(marker),
            entry.parts.includes(part as Part),
            `${part} (${marker})`,
          );
        }
        assertEquals(
          code.length <= entry.maxSize,
          true,
          `${code.length} bytes > ${entry.maxSize} bytes`,
        );
      });
    })
  );

  it("should tell all the parts in the whole package", async () => {
    // What the checks above look for is there to be found.
    const code = await bundle("all");
    for (const [part, marker] of Object.entries(PARTS)) {
      assertEquals(code.includes(marker), true, part);
    }
    assertEquals(
      code.length <= MAX_SIZE,
      true,
      `${code.length} bytes > ${MAX_SIZE} bytes`,
    );
  });
});
