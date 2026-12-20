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
 * which is minified: a message, or a name which a minifier does not change.
 */
const PARTS = {
  /** src/errors.ts */
  error: "HybridKemError",
  /** src/kem.ts: what every function of a hybrid KEM does with its options */
  native: "fallback is not the one of",
  /** src/kem.ts: the encapsulator of the Web Cryptography API */
  nativeEncapsulator: "failed to encapsulate",
  /** src/kem.ts: the decapsulator of the Web Cryptography API */
  nativeDecapsulator: "failed to decapsulate",
  /** src/native.ts: the key pair which the Web Cryptography API generates */
  nativeGenerate: '["decapsulateBits"]',
  /** src/native.ts: the public key which it derives from a seed */
  nativeDerive: "getPublicKey",
  /** src/hash.ts with src/sha3/keccak.ts: SHAKE256 and SHA3-256 */
  hash: "Uint32Array(50)",
  /**
   * What makes a fallback of the components: src/hybridKemKeyGen.ts,
   * src/hybridKemEncapsulator.ts and src/hybridKemDecapsulator.ts
   */
  components: "the components are not those of",
  /** src/hybridKemDecapsulator.ts: the public key of the traditional part */
  hybridDecapsulator: '"publicKey"',
  /**
   * What encapsulates in src/xdh.ts and src/ecdh.ts: the ephemeral key pair,
   * which is not extractable.
   */
  encapsulation: '!1,["deriveBits"]);',
  /** What decapsulates, of the hybrid KEM and of its traditional component */
  decapsulation: "has been destroyed",
  /** src/xdh.ts: the PrivateKeyInfo of an X25519 private key */
  xdh: "302e020100300506032b656e04220420",
  /** src/x25519/x25519.ts: X25519 in TypeScript */
  x25519: "121665n",
  /** src/ecdh.ts */
  ecdh: "Rejection sampling failed",
  /** src/p256.ts */
  p256: '"P-256"',
  /** src/p384.ts */
  p384: '"P-384"',
} as const;

type Part = keyof typeof PARTS;

/** The hybrid KEMs, which only what is of one of them names. */
const NAMES = ["MLKEM768-X25519", "MLKEM768-P256", "MLKEM1024-P384"];

interface Entry {
  /** The name of the file in ./entries, without the extension. */
  name: string;
  /** The parts which the application uses, and no others. */
  parts: Part[];
  /** The hybrid KEMs which the application names, and no others. */
  names: string[];
  /**
   * The size which the bundle must not exceed, in bytes: about 15% over what
   * it is. Raise it only for a change which is meant to add to the bundle.
   */
  maxSize: number;
}

const ENTRIES: Entry[] = [
  {
    // Neither a hybrid KEM nor the Web Cryptography API.
    name: "x25519",
    parts: ["x25519"],
    names: [],
    maxSize: 1650,
  },
  {
    // No hash: the hybrid KEM has it, and not its components.
    name: "x25519Component",
    parts: ["error", "encapsulation", "xdh"],
    names: ["MLKEM768-X25519"],
    maxSize: 3950,
  },
  {
    // The hybrid KEM of the Web Cryptography API only: no hash, no combiner
    // and nothing of a component.
    name: "nativeEncapsulator",
    parts: ["error", "native", "nativeEncapsulator"],
    names: ["MLKEM768-X25519"],
    maxSize: 3900,
  },
  {
    name: "nativeDecapsulator",
    parts: ["error", "native", "nativeDecapsulator", "decapsulation"],
    names: ["MLKEM1024-P384"],
    maxSize: 4350,
  },
  {
    name: "nativeKeyGen",
    parts: ["error", "native", "nativeGenerate", "nativeDerive"],
    names: ["MLKEM768-P256"],
    maxSize: 3950,
  },
  {
    // The four functions of a hybrid KEM share what reads their options.
    name: "native",
    parts: [
      "error",
      "native",
      "nativeEncapsulator",
      "nativeDecapsulator",
      "nativeGenerate",
      "nativeDerive",
      "decapsulation",
    ],
    names: ["MLKEM768-X25519"],
    maxSize: 6850,
  },
  {
    // With the components as the fallback: what generates, and not what
    // derives in the Web Cryptography API.
    name: "x25519KeyGen",
    parts: ["error", "native", "nativeGenerate", "hash", "components", "xdh"],
    names: ["MLKEM768-X25519"],
    maxSize: 14300,
  },
  {
    // No X25519 in TypeScript: it is not asked for.
    name: "x25519Encapsulator",
    parts: [
      "error",
      "native",
      "nativeEncapsulator",
      "hash",
      "components",
      "encapsulation",
      "xdh",
    ],
    names: ["MLKEM768-X25519"],
    maxSize: 16150,
  },
  {
    name: "x25519Decapsulator",
    parts: [
      "error",
      "native",
      "nativeDecapsulator",
      "hash",
      "components",
      "hybridDecapsulator",
      "decapsulation",
      "xdh",
    ],
    names: ["MLKEM768-X25519"],
    maxSize: 16350,
  },
  {
    name: "x25519Fallback",
    parts: [
      "error",
      "native",
      "nativeEncapsulator",
      "hash",
      "components",
      "encapsulation",
      "xdh",
      "x25519",
    ],
    names: ["MLKEM768-X25519"],
    maxSize: 17850,
  },
  {
    // Nothing of X25519, and nothing of the other curve.
    name: "p256Encapsulator",
    parts: [
      "error",
      "native",
      "nativeEncapsulator",
      "hash",
      "components",
      "encapsulation",
      "ecdh",
      "p256",
    ],
    names: ["MLKEM768-P256"],
    maxSize: 16350,
  },
  {
    name: "p384Decapsulator",
    parts: [
      "error",
      "native",
      "nativeDecapsulator",
      "hash",
      "components",
      "hybridDecapsulator",
      "decapsulation",
      "ecdh",
      "p384",
    ],
    names: ["MLKEM1024-P384"],
    maxSize: 16950,
  },
  {
    // The three hybrid KEMs share what is not of one of them.
    name: "allKems",
    parts: Object.keys(PARTS) as Part[],
    names: NAMES,
    maxSize: 29300,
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
        for (const name of NAMES) {
          assertEquals(
            code.includes(`"${name}"`),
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

  it("should not bundle the post-quantum component, which is the application's", async () => {
    // Nothing of ML-KEM: its functions are arguments.
    for (const name of ["native", "x25519Encapsulator", "allKems", "all"]) {
      const code = await bundle(name);
      assertEquals(code.includes("ML-KEM"), false, name);
      assertEquals(code.includes("3329"), false, name);
    }
  });

  it("should tell all the parts and the hybrid KEMs in the whole package", async () => {
    // What the checks above look for is there to be found.
    const code = await bundle("all");
    for (const [part, marker] of Object.entries(PARTS)) {
      assertEquals(code.includes(marker), true, part);
    }
    for (const name of NAMES) {
      assertEquals(code.includes(`"${name}"`), true, name);
    }
  });
});
