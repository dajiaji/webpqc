// Checks that an application bundles only what it uses of the package: above
// all, nothing of the implementation in TypeScript unless it passes it as a
// fallback.
//
// Each file in ./entries is an application which uses one thing. It is
// bundled and minified with `deno bundle`, and the bundle is searched for
// what tells the parts of the package apart. It is not one of the tests which
// dnt runs on Node.js (test/*.test.ts), as it runs Deno.

import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

/**
 * The parts of the package, by a string which only the part has in a bundle
 * which is minified: a message, or a name which a minifier does not change.
 */
const PARTS = {
  /** src/kem.ts: the functions which use the Web Cryptography API */
  native: "pass the option fallback",
  /** The encapsulator of src/kem.ts */
  nativeEncapsulator: "failed to encapsulate",
  /** The decapsulator of src/kem.ts */
  nativeDecapsulator: "failed to decapsulate",
  /** Key generation in the Web Cryptography API */
  nativeKeyGen: '["decapsulateBits"]',
  /** The public key of a seed in the Web Cryptography API */
  nativePublicKey: "getPublicKey",
  /** src/poly.ts, which every operation in TypeScript has: the zetas */
  typescript: "2571,2970",
  /** src/sha3/keccak.ts */
  hash: "Uint32Array(50)",
} as const;

type Part = keyof typeof PARTS;

/** The parameter sets, by their literals in src/params.ts. */
const NAMES = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

interface Entry {
  /** The name of the file in ./entries, without the extension. */
  name: string;
  /** The parts which the application uses, and no others. */
  parts: Part[];
  /** The parameter sets which the application uses, and no others. */
  names: string[];
  /**
   * The size which the bundle must not exceed, in bytes: about 15% over what
   * it is. Raise it only for a change which is meant to add to the bundle.
   */
  maxSize: number;
}

const ENTRIES: Entry[] = [
  {
    // Nothing of the implementation in TypeScript, nor of the hash functions.
    name: "encapsulator",
    parts: ["native", "nativeEncapsulator"],
    names: ["ML-KEM-768"],
    maxSize: 4000,
  },
  {
    name: "decapsulator",
    parts: ["native", "nativeDecapsulator"],
    names: ["ML-KEM-768"],
    maxSize: 4450,
  },
  {
    name: "keyGen",
    parts: ["native", "nativeKeyGen", "nativePublicKey"],
    names: ["ML-KEM-1024"],
    maxSize: 4000,
  },
  {
    // Every function which takes a fallback, with none.
    name: "native",
    parts: [
      "native",
      "nativeEncapsulator",
      "nativeDecapsulator",
      "nativeKeyGen",
      "nativePublicKey",
    ],
    names: ["ML-KEM-768"],
    maxSize: 7950,
  },
  {
    name: "keyGenFallback",
    parts: ["native", "nativeKeyGen", "typescript", "hash"],
    names: ["ML-KEM-768"],
    maxSize: 17100,
  },
  {
    name: "encapsulatorFallback",
    parts: ["native", "nativeEncapsulator", "typescript", "hash"],
    names: ["ML-KEM-768"],
    maxSize: 20250,
  },
  {
    name: "decapsulatorFallback",
    parts: ["native", "nativeDecapsulator", "typescript", "hash"],
    names: ["ML-KEM-512"],
    maxSize: 23900,
  },
  {
    // The implementation in TypeScript only.
    name: "expand",
    parts: ["typescript", "hash"],
    names: ["ML-KEM-768"],
    maxSize: 14900,
  },
  {
    name: "hash",
    parts: ["hash"],
    names: [],
    maxSize: 10000,
  },
];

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
  // without the notices of the licenses, which are comments
  return new TextDecoder().decode(stdout).replace(/\/\*![^]*?\*\//g, "")
    .trim();
}

describe("Tree shaking", () => {
  it("should leave nothing of the package which is imported for nothing", async () => {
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
        for (const name of NAMES) {
          assertEquals(
            code.includes(`name:"${name}"`),
            entry.names.includes(name),
            name,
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

  it("should tell all the parts and the parameter sets in the whole package", async () => {
    const code = await bundle("all");
    for (const [part, marker] of Object.entries(PARTS)) {
      assertEquals(code.includes(marker), true, part);
    }
    for (const name of NAMES) {
      assertEquals(code.includes(`name:"${name}"`), true, name);
    }
  });
});
