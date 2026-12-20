import {
  assertEquals,
  assertNotEquals,
  assertRejects,
  assertThrows,
} from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import * as vm from "node:vm";

import * as slhdsa from "../mod.ts";
import { SlhDsaError } from "../mod.ts";
import {
  createInternalSigner,
  createRecorded,
  createSuite,
  createTestableSlhDsa,
  recordArrays,
  type SlhDsaFunctions,
} from "./utils.ts";

const mod = slhdsa as unknown as Record<string, unknown>;

// The parameter sets with SHAKE, and then the ones with SHA2, which have the
// same sizes.
const PARAMS = ["Shake", "Sha2"].flatMap((hash) =>
  [
    { set: "128s", n: 16, sig: 7856 },
    { set: "128f", n: 16, sig: 17088 },
    { set: "192s", n: 24, sig: 16224 },
    { set: "192f", n: 24, sig: 35664 },
    { set: "256s", n: 32, sig: 29792 },
    { set: "256f", n: 32, sig: 49856 },
  ].map((p) => ({ ...p, hash }))
).map((p) => {
  const name = `SlhDsa${p.hash}${p.set}`;
  // "SHAKE-128s", "SHA2-128s", ...: the name of the algorithm after "SLH-DSA-"
  const id = `${p.hash.toUpperCase()}-${p.set}`;
  // the functions which the package exports for the parameter set
  const fns: SlhDsaFunctions = {
    generateKeyPair: mod[`generate${name}KeyPair`],
    deriveKeyPair: mod[`derive${name}KeyPair`],
    createSigner: mod[`create${name}Signer`],
    createVerifier: mod[`create${name}Verifier`],
  } as SlhDsaFunctions;
  for (const [key, fn] of Object.entries(fns)) {
    if (typeof fn !== "function") {
      throw new Error(`${name}: ${key} is not exported`);
    }
  }
  return {
    ...p,
    ...fns,
    name,
    id,
    alg: `SLH-DSA-${id}`,
    // with sign and verify for a key which is used only once
    create: () => createSuite(fns),
  };
});

// Key generation and signing are slow, and about ten times slower when the
// test coverage is measured, as `deno task test` does: signing once takes
// about a minute there with a parameter set for small signatures (s). So the
// tests here do not sign with them, which the tests with the ACVP vectors do,
// and the tests of the details use only the fastest parameter set of each
// set of hash functions: SHAKE, SHA2 of the security category 1, and SHA2
// of the security categories 3 and 5. The rest of the code is the same for
// all of them.
const FAST_PARAMS = PARAMS.filter((p) => p.name.endsWith("f"));
const DETAILED_PARAMS = PARAMS.filter((p) =>
  ["SlhDsaShake128f", "SlhDsaSha2128f", "SlhDsaSha2192f"].includes(p.name)
);

const paramsOf = (name: string) => {
  const p = PARAMS.find((p) => p.name === name);
  if (p === undefined) throw new Error(`${name}: no such parameter set`);
  return p;
};
const createSlhDsaShake128s = paramsOf("SlhDsaShake128s").create;
const createSlhDsaShake128f = paramsOf("SlhDsaShake128f").create;
const createSlhDsaShake192f = paramsOf("SlhDsaShake192f").create;
const createSlhDsaSha2128f = paramsOf("SlhDsaSha2128f").create;

// A Uint8Array which reports a length other than the number of its elements.
class FakeLength extends Uint8Array {
  #reported: number;
  constructor(size: number, reported: number) {
    super(size);
    this.#reported = reported;
  }
  override get byteLength(): number {
    return this.#reported;
  }
}

// A Uint8Array which reports fewer elements than it has.
class ShortLength extends Uint8Array {
  override get length(): number {
    return 1;
  }
}

const msg = new TextEncoder().encode("hello world");

FAST_PARAMS.forEach((p) =>
  describe(p.name, () => {
    describe("A sample code in README.", () => {
      it("should work normally", async () => {
        const [pk, sk] = await p.generateKeyPair();
        assertEquals(pk.length, 2 * p.n);
        assertEquals(sk.length, 4 * p.n);
        // the private key ends with the public key
        assertEquals(sk.subarray(2 * p.n), pk);

        const signer = await p.createSigner(sk);
        const sig = await signer.sign(msg);
        assertEquals(sig.length, p.sig);
        signer.destroy();

        const verifier = await p.createVerifier(pk);
        assertEquals(await verifier.verify(sig, msg), true);
        assertEquals(await verifier.verify(sig, msg.subarray(1)), false);
      });
    });
  })
);

PARAMS.forEach((p) =>
  describe(p.name, () => {
    describe("deriveKeyPair", () => {
      it("should derive a key pair of the expected form", async () => {
        const seed = new Uint8Array(3 * p.n);
        globalThis.crypto.getRandomValues(seed);
        const [pk, sk] = await p.deriveKeyPair(seed);
        assertEquals(pk.length, 2 * p.n);
        assertEquals(sk.length, 4 * p.n);
        // SK.seed || SK.prf || PK.seed, and then PK.root
        assertEquals(sk.subarray(0, 3 * p.n), seed);
        assertEquals(sk.subarray(2 * p.n), pk);
      });

      it("should validate the number of the octets which the seed has", async () => {
        for (const size of [0, 2 * p.n, 3 * p.n + 1]) {
          await assertRejects(
            () => p.deriveKeyPair(new FakeLength(size, 3 * p.n)),
            SlhDsaError,
            `seed must be ${3 * p.n} bytes in length`,
          );
        }
      });
    });

    describe("verify", () => {
      it("should reject a signature of an incorrect length", async () => {
        const verifier = await p.createVerifier(new Uint8Array(2 * p.n));
        for (const size of [0, p.sig - 1, p.sig + 1]) {
          assertEquals(await verifier.verify(new Uint8Array(size), msg), false);
        }
        // of the correct length, but not a signature
        assertEquals(await verifier.verify(new Uint8Array(p.sig), msg), false);
      });
    });

    describe("createSigner", () => {
      it("should create a signer which has the name of the algorithm", async () => {
        const alg = p.alg;
        for (const useWebCrypto of [true, false]) {
          const signer = await p.createSigner(new Uint8Array(4 * p.n), {
            useWebCrypto,
          });
          assertEquals(signer.alg, alg);
          // it cannot be changed
          assertThrows(
            () => (signer as { alg: string }).alg = "SLH-DSA",
            TypeError,
          );
          assertEquals(signer.alg, alg);
          // it is not a secret: it is there also after destroy()
          signer.destroy();
          assertEquals(signer.alg, alg);
        }
      });

      it("should throw SlhDsaError if the private key is not 4n octets", async () => {
        for (const size of [0, 2 * p.n, 4 * p.n - 1, 4 * p.n + 1]) {
          await assertRejects(
            () => p.createSigner(new Uint8Array(size)),
            SlhDsaError,
            "invalid private key",
          );
        }
        // The content is not validated here: the signer of a key whose parts
        // do not belong together fails to sign.
        const signer = await p.createSigner(new Uint8Array(4 * p.n));
        assertEquals(typeof signer.sign, "function");
      });

      it("should validate the number of the octets which the private key has", async () => {
        // a shorter key must not be accepted with zeros appended
        for (const size of [0, 2 * p.n, 4 * p.n + 1]) {
          await assertRejects(
            () => p.createSigner(new FakeLength(size, 4 * p.n)),
            SlhDsaError,
            "invalid private key",
          );
        }
      });
    });

    describe("createVerifier", () => {
      it("should create a verifier which has the name of the algorithm", async () => {
        const alg = p.alg;
        for (const useWebCrypto of [true, false]) {
          const verifier = await p.createVerifier(new Uint8Array(2 * p.n), {
            useWebCrypto,
          });
          assertEquals(verifier.alg, alg);
          // it cannot be changed
          assertThrows(
            () => (verifier as { alg: string }).alg = "SLH-DSA",
            TypeError,
          );
          assertEquals(verifier.alg, alg);
        }
      });

      it("should throw SlhDsaError if the public key is not 2n octets", async () => {
        for (const size of [0, 2 * p.n - 1, 2 * p.n + 1, 4 * p.n]) {
          await assertRejects(
            () => p.createVerifier(new Uint8Array(size)),
            SlhDsaError,
            "invalid public key",
          );
        }
      });

      it("should validate the number of the octets which the public key has", async () => {
        for (const size of [0, p.n, 2 * p.n + 1]) {
          await assertRejects(
            () => p.createVerifier(new FakeLength(size, 2 * p.n)),
            SlhDsaError,
            "invalid public key",
          );
        }
      });
    });
  })
);

DETAILED_PARAMS.forEach((p) =>
  describe(p.name, () => {
    describe("generateKeyPair", () => {
      it("should generate a different key pair each time", async () => {
        const ctx = p.create();
        const [pk1, sk1] = await ctx.generateKeyPair();
        const [pk2, sk2] = await ctx.generateKeyPair();
        assertNotEquals(pk1, pk2);
        assertNotEquals(sk1, sk2);
      });
    });

    describe("deriveKeyPair", () => {
      it("should derive the same key pair from the same seed", async () => {
        const ctx = p.create();
        const seed = new Uint8Array(3 * p.n).fill(1);
        const [pk, sk] = await ctx.deriveKeyPair(seed);
        const [pk2, sk2] = await ctx.deriveKeyPair(seed);
        assertEquals(pk, pk2);
        assertEquals(sk, sk2);
        const [pk3, _sk3] = await ctx.deriveKeyPair(
          new Uint8Array(3 * p.n).fill(2),
        );
        assertNotEquals(pk, pk3);
      });

      it("should throw SlhDsaError if the seed is not 3n octets", async () => {
        const ctx = p.create();
        for (const size of [0, 3 * p.n - 1, 3 * p.n + 1, 4 * p.n]) {
          await assertRejects(
            () => ctx.deriveKeyPair(new Uint8Array(size)),
            SlhDsaError,
            `seed must be ${3 * p.n} bytes in length`,
          );
        }
      });

      it("should not modify the seed", async () => {
        const ctx = p.create();
        const seed = new Uint8Array(3 * p.n).fill(0x2a);
        await ctx.deriveKeyPair(seed);
        assertEquals(seed, new Uint8Array(3 * p.n).fill(0x2a));
      });
    });

    describe("sign", () => {
      it("should be hedged by default", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const sig1 = await ctx.sign(sk, msg);
        const sig2 = await ctx.sign(sk, msg);
        assertNotEquals(sig1, sig2);
        assertEquals(await ctx.verify(pk, sig1, msg), true);
        assertEquals(await ctx.verify(pk, sig2, msg), true);
      });

      it("should be reproducible with a seed", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const seed = new Uint8Array(p.n);
        const sig1 = await ctx.sign(sk, msg, { seed });
        const sig2 = await ctx.sign(sk, msg, { seed });
        assertEquals(sig1, sig2);
        assertEquals(await ctx.verify(pk, sig1, msg), true);
        // a supplied seed belongs to the caller and is left as it is
        assertEquals(seed, new Uint8Array(p.n));

        const sig3 = await ctx.sign(sk, msg, {
          seed: new Uint8Array(p.n).fill(1),
        });
        assertNotEquals(sig1, sig3);
        assertEquals(await ctx.verify(pk, sig3, msg), true);
      });

      it("should be deterministic if requested", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const sig1 = await ctx.sign(sk, msg, { deterministic: true });
        const sig2 = await ctx.sign(sk, msg, { deterministic: true });
        assertEquals(sig1, sig2);
        assertEquals(await ctx.verify(pk, sig1, msg), true);
        // the deterministic variant uses PK.seed in place of the randomness
        const pkSeed = pk.subarray(0, p.n);
        assertEquals(await ctx.sign(sk, msg, { seed: pkSeed }), sig1);
        // the private key is left as it is
        assertEquals(sk.subarray(2 * p.n), pk);
      });

      it("should throw SlhDsaError if a seed is given for deterministic signing", async () => {
        const ctx = p.create();
        const [_pk, sk] = await ctx.generateKeyPair();
        await assertRejects(
          () =>
            ctx.sign(sk, msg, {
              deterministic: true,
              seed: new Uint8Array(p.n),
            }),
          SlhDsaError,
          "seed must not be given for deterministic signing",
        );
      });

      it("should throw SlhDsaError if deterministic is not a boolean", async () => {
        const ctx = p.create();
        const [_pk, sk] = await ctx.generateKeyPair();
        // "false" is truthy, and must not select the deterministic variant
        for (const invalid of ["false", "true", 1, 0, null, {}]) {
          await assertRejects(
            () => ctx.sign(sk, msg, { deterministic: asAny(invalid) }),
            SlhDsaError,
            "deterministic must be a boolean",
          );
        }
        // false is the default: the hedged variant
        const sig1 = await ctx.sign(sk, msg, { deterministic: false });
        const sig2 = await ctx.sign(sk, msg, { deterministic: false });
        assertNotEquals(sig1, sig2);
      });

      it("should sign an empty message", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const empty = new Uint8Array(0);
        const sig = await ctx.sign(sk, empty);
        assertEquals(await ctx.verify(pk, sig, empty), true);
        assertEquals(await ctx.verify(pk, sig, msg), false);
      });

      it("should sign a message longer than a block of the hash function", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const long = new Uint8Array(1000);
        globalThis.crypto.getRandomValues(long);
        const sig = await ctx.sign(sk, long);
        assertEquals(await ctx.verify(pk, sig, long), true);
        long[999] ^= 0x01;
        assertEquals(await ctx.verify(pk, sig, long), false);
      });

      it("should use all the octets which the message and the seed have", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const fake = new ShortLength(msg.length);
        fake.set(msg);
        const seed = new ShortLength(p.n).fill(7);
        const plainSeed = new Uint8Array(p.n).fill(7);
        const sig = await ctx.sign(sk, fake, { seed });
        assertEquals(await ctx.sign(sk, msg, { seed: plainSeed }), sig);
        assertEquals(await ctx.verify(pk, sig, msg), true);
        assertEquals(await ctx.verify(pk, sig, fake), true);
        assertEquals(await ctx.verify(pk, sig, msg.subarray(0, 1)), false);
        // by this implementation as well, which hashes the message as it is
        // given, where the runtime has SLH-DSA
        const js = await ctx.createVerifier(pk, { useWebCrypto: false });
        assertEquals(await js.verify(sig, fake), true);
        assertEquals(await js.verify(sig, msg.subarray(0, 1)), false);
      });

      it("should use all the octets which the context has", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const context = new ShortLength(16).fill(0x41);
        const plain = new Uint8Array(16).fill(0x41);
        const sig = await ctx.sign(sk, msg, { context });
        assertEquals(await ctx.verify(pk, sig, msg, { context: plain }), true);
        assertEquals(await ctx.verify(pk, sig, msg, { context }), true);
        assertEquals(
          await ctx.verify(pk, sig, msg, { context: plain.subarray(0, 1) }),
          false,
        );
      });

      it("should bind the signature to the context", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const context = new Uint8Array(255).fill(0x41);
        const sig = await ctx.sign(sk, msg, { context });
        assertEquals(await ctx.verify(pk, sig, msg, { context }), true);
        assertEquals(await ctx.verify(pk, sig, msg), false);
        assertEquals(
          await ctx.verify(pk, sig, msg, { context: context.subarray(1) }),
          false,
        );
        // the empty context is the default
        const sig2 = await ctx.sign(sk, msg, { context: new Uint8Array(0) });
        assertEquals(await ctx.verify(pk, sig2, msg), true);
      });

      it("should throw SlhDsaError if the context is too long", async () => {
        const ctx = p.create();
        const [_pk, sk] = await ctx.generateKeyPair();
        await assertRejects(
          () => ctx.sign(sk, msg, { context: new Uint8Array(256) }),
          SlhDsaError,
          "context must be at most 255 bytes in length",
        );
      });

      it("should throw SlhDsaError if the seed is not n octets", async () => {
        const ctx = p.create();
        const [_pk, sk] = await ctx.generateKeyPair();
        for (const size of [0, p.n - 1, p.n + 1]) {
          await assertRejects(
            () => ctx.sign(sk, msg, { seed: new Uint8Array(size) }),
            SlhDsaError,
            `seed must be ${p.n} bytes in length`,
          );
        }
      });

      it("should throw SlhDsaError if the private key is invalid", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        // of an incorrect length: rejected when the signer is created
        for (const invalid of [new Uint8Array(0), sk.subarray(1), pk]) {
          await assertRejects(
            () => ctx.createSigner(invalid),
            SlhDsaError,
            "invalid private key",
          );
        }
        // Each part of the private key which does not belong to the others:
        // SK.seed, PK.seed and PK.root. (SK.prf is not related to them.)
        for (const pos of [0, 2 * p.n, 3 * p.n]) {
          const broken = sk.slice();
          broken[pos] ^= 0x01;
          const signer = await ctx.createSigner(broken);
          await assertRejects(
            () => signer.sign(msg),
            SlhDsaError,
            "invalid private key",
          );
        }
      });

      it("should sign any number of messages with the key it holds", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const signer = await ctx.createSigner(sk);
        const verifier = await ctx.createVerifier(pk);
        const msg2 = new TextEncoder().encode("hello world!");
        const sig1 = await signer.sign(msg);
        const sig2 = await signer.sign(msg2);
        assertEquals(await verifier.verify(sig1, msg), true);
        assertEquals(await verifier.verify(sig2, msg2), true);
        assertEquals(await verifier.verify(sig1, msg2), false);
        assertEquals(await verifier.verify(sig2, msg), false);
      });

      it("should hold a copy of the keys", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const skCopy = sk.slice();
        const pkCopy = pk.slice();
        const signer = await ctx.createSigner(skCopy);
        const verifier = await ctx.createVerifier(pkCopy);
        // what the caller does with its keys afterwards has no effect
        skCopy.fill(0);
        pkCopy.fill(0);
        const sig = await signer.sign(msg);
        assertEquals(await verifier.verify(sig, msg), true);
        assertEquals(await ctx.verify(pk, sig, msg), true);
      });
    });

    describe("destroy", () => {
      it("should give access to nothing but alg, sign and destroy", async () => {
        const ctx = p.create();
        const [_pk, sk] = await ctx.generateKeyPair();
        const signer = await p.createSigner(sk);
        assertEquals(Reflect.ownKeys(signer), []);
        assertEquals(
          Reflect.ownKeys(Object.getPrototypeOf(signer)).sort(),
          ["alg", "constructor", "destroy", "sign"],
        );
        signer.destroy();
      });

      it("should not have the private key as a property", async () => {
        const ctx = p.create();
        const [_pk, sk] = await ctx.generateKeyPair();
        const [signer, held] = await createRecorded(
          sk,
          () => ctx.createSigner(sk),
        );
        // what serializes an instance copies its properties
        const buffers = new Set(held.map((x) => x.buffer));
        for (const value of Object.values(signer)) {
          assertEquals(
            ArrayBuffer.isView(value) && buffers.has(value.buffer),
            false,
          );
        }
        // SK.seed || SK.prf: the rest of the key is the public key
        const secret = JSON.stringify(sk.subarray(0, 2 * p.n)).slice(1, -1);
        assertEquals(JSON.stringify(signer).includes(secret), false);
        signer.destroy();
      });

      it("should erase the private key and make sign reject", async () => {
        const ctx = p.create();
        const [_pk, sk] = await ctx.generateKeyPair();
        const [signer, held] = await createRecorded(
          sk,
          () => ctx.createSigner(sk),
        );
        await signer.sign(msg);
        for (const x of held) {
          assertEquals(x.every((v, i) => v === sk[i]), true);
        }

        signer.destroy();
        for (const x of held) {
          assertEquals(x.every((v) => v === 0), true);
        }
        for (let i = 0; i < 2; i++) {
          await assertRejects(
            () => signer.sign(msg),
            SlhDsaError,
            "the signer has been destroyed",
          );
        }
        // destroying twice is harmless, and the key of the caller is left
        // as it is
        signer.destroy();
        assertNotEquals(sk, new Uint8Array(4 * p.n));
      });

      it("should not affect another signer of the same key", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const signer1 = await ctx.createSigner(sk);
        const signer2 = await ctx.createSigner(sk);
        signer1.destroy();
        const sig = await signer2.sign(msg);
        assertEquals(await ctx.verify(pk, sig, msg), true);
      });
    });

    describe("verify", () => {
      it("should reject a modified message, signature or key", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const [pk2, _sk2] = await ctx.generateKeyPair();
        const sig = await ctx.sign(sk, msg);
        assertEquals(await ctx.verify(pk, sig, msg), true);

        assertEquals(await ctx.verify(pk2, sig, msg), false);
        assertEquals(await ctx.verify(pk, sig, msg.subarray(1)), false);
        // PK.seed and PK.root
        for (const pos of [0, p.n, 2 * p.n - 1]) {
          const modified = pk.slice();
          modified[pos] ^= 0x01;
          assertEquals(await ctx.verify(modified, sig, msg), false);
        }
        // R, the FORS signature, and the first and the last XMSS signatures
        // of the hypertree signature
        const ht = sig.length - 1;
        for (const pos of [0, p.n, 1000, ht - 2000, ht - p.n, ht]) {
          const modified = sig.slice();
          modified[pos] ^= 0x01;
          assertEquals(await ctx.verify(pk, modified, msg), false, `at ${pos}`);
        }
      });

      it("should reject a signature of an incorrect length", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const sig = await ctx.sign(sk, msg);
        const longer = new Uint8Array(sig.length + 1);
        longer.set(sig);
        assertEquals(await ctx.verify(pk, new Uint8Array(0), msg), false);
        assertEquals(await ctx.verify(pk, sig.subarray(1), msg), false);
        assertEquals(await ctx.verify(pk, longer, msg), false);
      });

      it("should reject a public key of an incorrect length", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const sig = await ctx.sign(sk, msg);
        // rejected when the verifier is created
        for (const invalid of [new Uint8Array(0), pk.subarray(1), sk]) {
          await assertRejects(
            () => ctx.verify(invalid, sig, msg),
            SlhDsaError,
            "invalid public key",
          );
        }
      });

      it("should verify again after a rejection", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const sig = await ctx.sign(sk, msg);
        assertEquals(await ctx.verify(pk, sig.subarray(1), msg), false);
        const modified = sig.slice();
        modified.fill(0xFF, sig.length - 8);
        assertEquals(await ctx.verify(pk, modified, msg), false);
        assertEquals(await ctx.verify(pk, sig, msg), true);
      });

      it("should throw SlhDsaError if the context is too long", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const sig = await ctx.sign(sk, msg);
        await assertRejects(
          () => ctx.verify(pk, sig, msg, { context: new Uint8Array(256) }),
          SlhDsaError,
          "context must be at most 255 bytes in length",
        );
      });

      it("should accept the arguments as views at an offset", async () => {
        const ctx = p.create();
        const [pk, sk] = await ctx.generateKeyPair();
        const at = (v: Uint8Array): Uint8Array => {
          const buf = new Uint8Array(v.length + 7).fill(0xEE);
          buf.set(v, 5);
          return buf.subarray(5, 5 + v.length);
        };
        const seed = new Uint8Array(p.n).fill(3);
        const sig = await ctx.sign(sk, msg, { seed });
        assertEquals(await ctx.sign(at(sk), at(msg), { seed: at(seed) }), sig);
        assertEquals(await ctx.verify(at(pk), at(sig), at(msg)), true);
      });
    });
  })
);

describe("interoperability between parameter sets", () => {
  it("should not accept keys of another security category", async () => {
    const ctx128 = createSlhDsaShake128f();
    const ctx192 = createSlhDsaShake192f();
    const [pk, sk] = await ctx128.generateKeyPair();
    const sig = await ctx128.sign(sk, msg);
    await assertRejects(
      () => ctx192.createSigner(sk),
      SlhDsaError,
      "invalid private key",
    );
    await assertRejects(
      () => ctx192.createVerifier(pk),
      SlhDsaError,
      "invalid public key",
    );
    // a verifier of another security category rejects the signature by its
    // length
    const [pk192, _sk192] = await ctx192.generateKeyPair();
    assertEquals(await ctx192.verify(pk192, sig, msg), false);
  });

  it("should not accept keys of the other parameter set of the same security category", async () => {
    // The keys of SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-128f have the same
    // sizes, but PK.root is the root of another hypertree.
    const ctxS = createSlhDsaShake128s();
    const ctxF = createSlhDsaShake128f();
    const [pkS, skS] = await ctxS.deriveKeyPair(new Uint8Array(48).fill(1));
    await assertRejects(
      () => ctxF.sign(skS, msg),
      SlhDsaError,
      "invalid private key",
    );
    const [pkF, skF] = await ctxF.generateKeyPair();
    const sig = await ctxF.sign(skF, msg);
    assertEquals(await ctxF.verify(pkF, sig, msg), true);
    assertEquals(await ctxS.verify(pkF, sig, msg), false);
    assertEquals(await ctxF.verify(pkS, sig, msg), false);
  });

  it("should not accept keys of the parameter set with the other hash functions", async () => {
    // The keys of SLH-DSA-SHAKE-128f and SLH-DSA-SHA2-128f have the same
    // sizes, and the same seed makes the same SK.seed, SK.prf and PK.seed
    // of them, but PK.root is the root of a hypertree of other hash values.
    const shake = createSlhDsaShake128f();
    const sha2 = createSlhDsaSha2128f();
    const seed = new Uint8Array(48).fill(1);
    const [pkShake, skShake] = await shake.deriveKeyPair(seed);
    const [pkSha2, skSha2] = await sha2.deriveKeyPair(seed);
    assertEquals(skSha2.subarray(0, 48), skShake.subarray(0, 48));
    assertNotEquals(pkSha2, pkShake);
    await assertRejects(
      () => sha2.sign(skShake, msg),
      SlhDsaError,
      "invalid private key",
    );
    await assertRejects(
      () => shake.sign(skSha2, msg),
      SlhDsaError,
      "invalid private key",
    );
    for (
      const [ctx, pk, sk, other, otherPk] of [
        [shake, pkShake, skShake, sha2, pkSha2],
        [sha2, pkSha2, skSha2, shake, pkShake],
      ] as const
    ) {
      const sig = await ctx.sign(sk, msg);
      assertEquals(await ctx.verify(pk, sig, msg), true);
      assertEquals(await other.verify(pk, sig, msg), false);
      assertEquals(await other.verify(otherPk, sig, msg), false);
    }
  });
});

describe("separation of the signer and the verifier", () => {
  PARAMS.forEach((p) =>
    it(`${p.name} should expose only the operations of each role`, async () => {
      const signer = await p.createSigner(new Uint8Array(4 * p.n));
      const verifier = await p.createVerifier(new Uint8Array(2 * p.n));
      assertEquals(typeof signer.sign, "function");
      assertEquals(typeof signer.destroy, "function");
      assertEquals("verify" in signer, false);
      assertEquals(typeof verifier.verify, "function");
      for (const name of ["sign", "destroy"]) {
        assertEquals(name in verifier, false, name);
      }
      // key generation is not a part of them
      for (const name of ["generateKeyPair", "deriveKeyPair"]) {
        assertEquals(name in signer, false, name);
        assertEquals(name in verifier, false, name);
      }
    })
  );
});

// deno-lint-ignore no-explicit-any
const asAny = (v: unknown): any => v;

describe("arguments which are not Uint8Array", () => {
  // An ArrayBuffer has `byteLength` but no elements, so it must not be
  // accepted and silently handled as an empty input.
  const invalids = [
    new ArrayBuffer(48),
    new Uint16Array(24),
    new DataView(new ArrayBuffer(48)),
    Array.from(new Uint8Array(48)),
    "00".repeat(48),
    null,
  ];

  it("should be rejected by deriveKeyPair", async () => {
    const ctx = createSlhDsaShake128f();
    for (const invalid of invalids) {
      await assertRejects(
        () => ctx.deriveKeyPair(asAny(invalid)),
        SlhDsaError,
        "seed must be a Uint8Array",
      );
    }
  });

  it("should be rejected by sign", async () => {
    const ctx = createSlhDsaShake128f();
    const [_pk, sk] = await ctx.generateKeyPair();
    for (const invalid of invalids) {
      await assertRejects(
        () => ctx.sign(asAny(invalid), msg),
        SlhDsaError,
        "sk must be a Uint8Array",
      );
      await assertRejects(
        () => ctx.sign(sk, asAny(invalid)),
        SlhDsaError,
        "msg must be a Uint8Array",
      );
      await assertRejects(
        () => ctx.sign(sk, msg, { context: asAny(invalid) }),
        SlhDsaError,
        "context must be a Uint8Array",
      );
      await assertRejects(
        () => ctx.sign(sk, msg, { seed: asAny(invalid) }),
        SlhDsaError,
        "seed must be a Uint8Array",
      );
    }
    await assertRejects(
      () => ctx.sign(sk, asAny(sk.buffer)),
      SlhDsaError,
      "msg must be a Uint8Array",
    );
  });

  it("should be rejected by verify", async () => {
    const ctx = createSlhDsaShake128f();
    const [pk, sk] = await ctx.generateKeyPair();
    const sig = await ctx.sign(sk, msg);
    for (const invalid of invalids) {
      await assertRejects(
        () => ctx.verify(asAny(invalid), sig, msg),
        SlhDsaError,
        "pk must be a Uint8Array",
      );
      await assertRejects(
        () => ctx.verify(pk, asAny(invalid), msg),
        SlhDsaError,
        "sig must be a Uint8Array",
      );
      await assertRejects(
        () => ctx.verify(pk, sig, asAny(invalid)),
        SlhDsaError,
        "msg must be a Uint8Array",
      );
      await assertRejects(
        () => ctx.verify(pk, sig, msg, { context: asAny(invalid) }),
        SlhDsaError,
        "context must be a Uint8Array",
      );
    }
    // The same octets as the key and the message, as ArrayBuffer.
    await assertRejects(
      () => ctx.verify(asAny(pk.buffer), sig, msg),
      SlhDsaError,
      "pk must be a Uint8Array",
    );
    await assertRejects(
      () => ctx.verify(pk, sig, asAny(msg.buffer)),
      SlhDsaError,
      "msg must be a Uint8Array",
    );
  });

  it("should accept a subclass of Uint8Array", async () => {
    class Bytes extends Uint8Array {}
    const ctx = createSlhDsaShake128f();
    const seed = new Bytes(48).fill(7);
    const [pk, sk] = await ctx.deriveKeyPair(seed);
    const [pk2, _sk2] = await ctx.deriveKeyPair(new Uint8Array(48).fill(7));
    assertEquals(pk, pk2);
    const sig = await ctx.sign(sk, Bytes.from(msg));
    assertEquals(await ctx.verify(pk, sig, msg), true);
  });

  it("should accept a Uint8Array created in another realm", async () => {
    const ctx = createSlhDsaShake128f();
    const [pk, sk] = await ctx.deriveKeyPair(new Uint8Array(48).fill(7));
    const sig = await ctx.sign(sk, msg, { seed: new Uint8Array(16) });
    for (
      const code of [
        "new Uint8Array(48).fill(7)",
        "class Bytes extends Uint8Array {}; new Bytes(48).fill(7)",
      ]
    ) {
      const seed: Uint8Array = vm.runInNewContext(code);
      assertEquals(seed instanceof Uint8Array, false);
      const [pk2, sk2] = await ctx.deriveKeyPair(seed);
      assertEquals(pk2, pk);
      assertEquals(sk2, sk);
    }
    const foreign = (v: Uint8Array): Uint8Array =>
      vm.runInNewContext(
        `class Bytes extends Uint8Array {}; Bytes.from([${v.join(",")}])`,
      );
    assertEquals(
      await ctx.sign(foreign(sk), foreign(msg), {
        seed: foreign(new Uint8Array(16)),
      }),
      sig,
    );
    assertEquals(
      await ctx.verify(foreign(pk), foreign(sig), foreign(msg)),
      true,
    );
  });

  it("should reject an object which pretends to be a Uint8Array", async () => {
    const ctx = createSlhDsaShake128f();
    const fakes = [
      { constructor: { name: "Uint8Array" }, length: 48, byteLength: 48 },
      { [Symbol.toStringTag]: "Uint8Array", length: 48, byteLength: 48 },
      new Proxy(new Uint8Array(48), {}),
      vm.runInNewContext("new ArrayBuffer(48)"),
      vm.runInNewContext("new Uint16Array(24)"),
    ];
    for (const fake of fakes) {
      await assertRejects(
        () => ctx.deriveKeyPair(asAny(fake)),
        SlhDsaError,
        "seed must be a Uint8Array",
      );
    }
  });
});

describe("arguments which have lost their elements", () => {
  // The length of such a Uint8Array is 0, so it must not be accepted and
  // silently handled as an empty input.
  const detached = (size: number): Uint8Array => {
    const v = new Uint8Array(size).fill(1);
    structuredClone(v, { transfer: [v.buffer] });
    return v;
  };
  const outOfBounds = (size: number): Uint8Array => {
    const buf = new (asAny(ArrayBuffer))(size + 8, { maxByteLength: size + 8 });
    const v = new Uint8Array(buf, 8, size);
    buf.resize(4);
    return v;
  };
  const error = "must not be detached or out of bounds";

  for (
    const [kind, lost] of [["detached", detached], [
      "out of bounds",
      outOfBounds,
    ]] as const
  ) {
    it(`should be rejected by deriveKeyPair if ${kind}`, async () => {
      const ctx = createSlhDsaShake128f();
      assertEquals(lost(48).byteLength, 0);
      await assertRejects(
        () => ctx.deriveKeyPair(lost(48)),
        SlhDsaError,
        "seed " + error,
      );
    });

    it(`should be rejected by sign if ${kind}`, async () => {
      const ctx = createSlhDsaShake128f();
      const [_pk, sk] = await ctx.generateKeyPair();
      await assertRejects(
        () => ctx.sign(lost(64), msg),
        SlhDsaError,
        "sk " + error,
      );
      await assertRejects(
        () => ctx.sign(sk, lost(3)),
        SlhDsaError,
        "msg " + error,
      );
      await assertRejects(
        () => ctx.sign(sk, msg, { context: lost(3) }),
        SlhDsaError,
        "context " + error,
      );
      await assertRejects(
        () => ctx.sign(sk, msg, { seed: lost(16) }),
        SlhDsaError,
        "seed " + error,
      );
    });

    it(`should be rejected by verify if ${kind}`, async () => {
      const ctx = createSlhDsaShake128f();
      const [pk, sk] = await ctx.generateKeyPair();
      // The signatures which the lost arguments would be taken for.
      const empty = new Uint8Array(0);
      const sig = await ctx.sign(sk, empty);
      const ctxSig = await ctx.sign(sk, msg, { context: empty });
      assertEquals(await ctx.verify(pk, sig, empty), true);
      assertEquals(await ctx.verify(pk, ctxSig, msg, { context: empty }), true);
      await assertRejects(
        () => ctx.verify(lost(32), sig, empty),
        SlhDsaError,
        "pk " + error,
      );
      await assertRejects(
        () => ctx.verify(pk, lost(17088), empty),
        SlhDsaError,
        "sig " + error,
      );
      await assertRejects(
        () => ctx.verify(pk, sig, lost(3)),
        SlhDsaError,
        "msg " + error,
      );
      await assertRejects(
        () => ctx.verify(pk, ctxSig, msg, { context: lost(3) }),
        SlhDsaError,
        "context " + error,
      );
    });
  }

  it("should be rejected even if a subclass hides the lost length", async () => {
    // A subclass is accepted, and can override what the length looks like.
    class Fixed extends Uint8Array {
      override get byteLength(): number {
        return 3;
      }
    }
    const ctx = createSlhDsaShake128f();
    const [_pk, sk] = await ctx.generateKeyPair();
    const lost = new Fixed(3).fill(1);
    assertEquals((await ctx.sign(sk, lost)).byteLength, 17088);
    structuredClone(lost, { transfer: [lost.buffer] });
    assertEquals(lost.byteLength, 3);
    assertEquals(lost.length, 0);
    await assertRejects(() => ctx.sign(sk, lost), SlhDsaError, "msg " + error);
    await assertRejects(
      () => ctx.sign(sk, msg, { context: lost }),
      SlhDsaError,
      "context " + error,
    );
  });
});

describe("arguments which do not stay as they were validated", () => {
  // by this implementation, and by default: the Web Cryptography API where
  // the runtime has SLH-DSA
  const OPTIONS = [{ useWebCrypto: false }, {}];
  const detach = (v: Uint8Array<ArrayBuffer>): void => {
    structuredClone(v.buffer, { transfer: [v.buffer] });
  };
  const error = "must not be detached or out of bounds";

  // A getter of the options is code of the caller, which runs inside sign()
  // and verify(): the arguments are validated after it.
  for (const o of OPTIONS) {
    const label = JSON.stringify(o);

    it(`should not sign a message which a getter of the options detaches (${label})`, async () => {
      const ctx = createSlhDsaShake128f();
      const [_pk, sk] = await ctx.generateKeyPair();
      const signer = await ctx.createSigner(sk, o);
      for (const name of ["context", "seed", "deterministic"]) {
        const m = msg.slice();
        const opts = Object.defineProperty({}, name, {
          get: () => detach(m),
        });
        await assertRejects(
          () => signer.sign(m, opts),
          SlhDsaError,
          "msg " + error,
        );
      }
      signer.destroy();
    });

    it(`should not verify a message or a signature which a getter of the options detaches (${label})`, async () => {
      const ctx = createSlhDsaShake128f();
      const [pk, sk] = await ctx.generateKeyPair();
      // a signature on the empty message, which a detached one looks like
      const sig = await ctx.sign(sk, new Uint8Array(0));
      const verifier = await ctx.createVerifier(pk, o);
      for (const lost of ["msg", "sig"]) {
        const m = msg.slice();
        const s = sig.slice();
        const opts = {
          get context(): undefined {
            detach(lost === "msg" ? m : s);
            return undefined;
          },
        };
        await assertRejects(
          () => verifier.verify(s, m, opts),
          SlhDsaError,
          `${lost} ${error}`,
        );
      }
      assertEquals(await verifier.verify(sig, new Uint8Array(0)), true);
    });

    it(`should make sign reject if a getter of the options destroys the signer (${label})`, async () => {
      const ctx = createSlhDsaShake128f();
      const [_pk, sk] = await ctx.generateKeyPair();
      for (const name of ["context", "seed", "deterministic"]) {
        const signer = await ctx.createSigner(sk, o);
        const opts = Object.defineProperty({}, name, {
          get: () => signer.destroy(),
        });
        await assertRejects(
          () => signer.sign(msg, opts),
          SlhDsaError,
          "the signer has been destroyed",
        );
      }
    });

    // A subclass is accepted, and can override the methods of Uint8Array:
    // none of them may give the octets which are verified.
    it(`should verify the octets which the signature has, whatever its methods give (${label})`, async () => {
      const ctx = createSlhDsaShake128f();
      const [pk, sk] = await ctx.generateKeyPair();
      const sig = await ctx.sign(sk, msg);
      const verifier = await ctx.createVerifier(pk, o);
      // R of the valid signature, in place of the one which the object has
      class Borrowed extends Uint8Array {
        override subarray(
          begin?: number,
          end?: number,
        ): Uint8Array<ArrayBuffer> {
          return sig.subarray(begin, end) as Uint8Array<ArrayBuffer>;
        }
      }
      const borrowed = new Borrowed(sig.length);
      borrowed.set(sig);
      assertEquals(await verifier.verify(borrowed, msg), true);
      borrowed.fill(0, 0, 16);
      assertEquals(await verifier.verify(borrowed, msg), false);

      // the same through the species of a Uint8Array which is no subclass
      const species = sig.slice().fill(0, 0, 16);
      Object.defineProperty(species, "constructor", {
        value: {
          [Symbol.species]: function () {
            return sig.subarray(0, 16);
          },
        },
      });
      assertEquals(await verifier.verify(species, msg), false);
      assertEquals(await verifier.verify(sig, msg), true);
    });
  }

  // The message is hashed twice, for the randomizer R and for the message
  // digest. Whatever is written to the message between the two, as another
  // thread can to one on a SharedArrayBuffer, both are of the same octets:
  // the signature is the one of the message which was given, not R of it
  // with the digest of another one. The write is done here, at that very
  // point, so that the outcome does not depend on the timing of a thread.
  for (
    const [variant, opts] of Object.entries<slhdsa.SlhDsaSignOptions>({
      "hedged": {},
      "deterministic": { deterministic: true },
      "with a seed": { seed: new Uint8Array(16).fill(9) },
    })
  ) {
    it(`should sign the message which was given, whatever is written to it meanwhile (${variant})`, async () => {
      const ctx = createSlhDsaShake128f();
      const [pk, sk] = await ctx.deriveKeyPair(new Uint8Array(48).fill(7));
      const signer = asAny(
        await createInternalSigner("SHAKE-128f", sk, { useWebCrypto: false }),
      );
      const verifier = await ctx.createVerifier(pk, { useWebCrypto: false });
      try {
        const shared = new Uint8Array(new SharedArrayBuffer(64));
        const given = new Uint8Array(shared);
        const expected: Uint8Array = await signer.sign(given, opts);

        // R has been computed when the message digest is about to be
        let written = 0;
        const computeDigest = signer._computeDigest;
        signer._computeDigest = function (...args: unknown[]) {
          shared[0] ^= 1;
          written++;
          return computeDigest.apply(this, args);
        };
        const sig: Uint8Array = await signer.sign(shared, opts);
        assertEquals(written, 1);
        assertEquals(shared[0], 1);

        assertEquals(await verifier.verify(sig, given), true);
        assertEquals(await verifier.verify(sig, shared), false);
        if (variant !== "hedged") {
          assertEquals(sig, expected);
        }
      } finally {
        signer.destroy();
      }
    });
  }
});

describe("zeroization of the working buffers", () => {
  // deno-lint-ignore no-explicit-any
  const internals = (v: unknown): any => v;
  const isZero = (v: ArrayLike<number>) =>
    Array.prototype.every.call(v, (x: number) => x === 0);

  const SHARED = [
    "_adrs",
    "_adrs2",
    "_digest",
    "_indices",
    "_digits",
    "_wots",
    "_roots",
    "_node",
    "_pair",
  ];
  const SIGNER_ONLY = ["_skAdrs", "_tree", "_forsSk"];
  // The buffers of the hash functions: of SHAKE, of SHA2 of the security
  // category 1, and what SHA2 of the security categories 3 and 5 adds.
  const SHA2 = ["_mid", "_st", "_w", "_block", "_shaMid", "_adrsC", "_digest"];
  const HASH: Record<string, string[]> = {
    "SHAKE-128f": ["_state"],
    "SHA2-128f": SHA2,
    "SHA2-192f": [...SHA2, "_st512", "_w512", "_block512"],
  };
  // The ones of the hash function for the inputs of any length.
  const SHA = ["state", "_w", "_buf"];

  function assertCleared(
    pair: { signer: unknown; verifier: unknown },
    id = "SHAKE-128f",
  ) {
    for (const ctx of [pair.signer, pair.verifier]) {
      const names = ctx === pair.signer ? [...SHARED, ...SIGNER_ONLY] : SHARED;
      for (const name of names) {
        assertEquals(isZero(internals(ctx)[name]), true, name);
      }
      const h = internals(ctx)._h;
      for (const name of HASH[id]) {
        assertEquals(isZero(h[name]), true, `_h.${name}`);
      }
      if (id === "SHAKE-128f") {
        assertEquals(isZero(h._shake.state), true, "_h._shake.state");
        // only the key which the instance holds is kept: no view of a part
        // of it is left
        assertEquals(h._pkSeed.length, 0, "_h._pkSeed");
      } else {
        for (const name of SHA) {
          assertEquals(isZero(h._sha[name]), true, `_h._sha.${name}`);
        }
        assertEquals(h._counter[3], 0, "_h._counter");
      }
      for (const name of ["_treeHi", "_treeLo", "_leaf"]) {
        assertEquals(internals(ctx)[name], 0, name);
      }
    }
  }

  // After an operation, the buffers below have values derived from the
  // message or the key, unless they are wiped.
  DETAILED_PARAMS.forEach((p) =>
    it(`${p.name} should have something to clear`, async () => {
      const ctx = createTestableSlhDsa(p.alg);
      const [pk, sk] = await ctx.generateKeyPair();
      const signer = internals(await ctx.createSigner(sk));
      const verifier = internals(await ctx.createVerifier(pk));
      signer._zero = () => {};
      verifier._zero = () => {};
      const sig = await signer.sign(msg);
      for (const name of [...SHARED, ...SIGNER_ONLY]) {
        // only the computation of a root from a signature uses _pair
        if (name === "_pair") continue;
        assertEquals(isZero(signer[name]), false, name);
      }
      assertEquals(await verifier.verify(sig, msg), true);
      for (const name of SHARED) {
        assertEquals(isZero(verifier[name]), false, name);
      }
      for (const h of [signer._h, verifier._h]) {
        for (const name of HASH[p.id]) {
          assertEquals(isZero(h[name]), false, `_h.${name}`);
        }
        if (p.hash === "Shake") {
          assertEquals(isZero(h._shake.state), false, "_h._shake.state");
          assertEquals(h._pkSeed.length, p.n, "_h._pkSeed");
        } else {
          for (const name of SHA) {
            assertEquals(isZero(h._sha[name]), false, `_h._sha.${name}`);
          }
        }
      }
    })
  );

  // by this implementation, and by default: the Web Cryptography API where
  // the runtime has SLH-DSA, with the checks which are done here
  DETAILED_PARAMS.flatMap((p) =>
    [{ useWebCrypto: false }, {}].map((o) => ({ p, o }))
  ).forEach(({ p, o }) =>
    it(`${p.name} should leave nothing behind (${JSON.stringify(o)})`, async () => {
      const [pk, sk] = await p.generateKeyPair();
      const signer = await createInternalSigner(p.id, sk, o);
      const verifier = await p.createVerifier(pk, o);
      const pair = { signer, verifier };
      assertCleared(pair, p.id);
      const sig = await signer.sign(msg);
      assertCleared(pair, p.id);
      assertEquals(await verifier.verify(sig, msg), true);
      assertCleared(pair, p.id);

      // rejected by the comparison with PK.root
      assertEquals(await verifier.verify(sig, msg.subarray(1)), false);
      assertCleared(pair, p.id);
      // rejected by the length
      assertEquals(await verifier.verify(sig.subarray(1), msg), false);
      assertCleared(pair, p.id);
      // rejected by the validation of the arguments
      await assertRejects(
        () => signer.sign(msg, { context: new Uint8Array(256) }),
        SlhDsaError,
      );
      await assertRejects(
        () => verifier.verify(sig, msg, { context: new Uint8Array(256) }),
        SlhDsaError,
      );
      assertCleared(pair, p.id);
      // rejected by the private key validation
      const badSk = sk.slice();
      badSk[0] ^= 0x01;
      const badSigner = await createInternalSigner(p.id, badSk, o);
      await assertRejects(() => badSigner.sign(msg), SlhDsaError);
      assertCleared({ signer: badSigner, verifier }, p.id);
      // after the private key is erased
      signer.destroy();
      await assertRejects(() => signer.sign(msg), SlhDsaError);
      assertCleared(pair, p.id);
    })
  );

  // sign() works on a copy of the seed which it is given.
  it("should leave no copy of the seed behind", async () => {
    const ctx = createSlhDsaShake128f();
    const [_pk, sk] = await ctx.generateKeyPair();
    const signer = await ctx.createSigner(sk);
    const seed = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const given = seed.slice();
    const [sig, allocated] = await recordArrays(() =>
      signer.sign(msg, { seed })
    );
    assertEquals(allocated.includes(sig), true);
    assertEquals(
      allocated.some((x) =>
        x.length === given.length && x.every((v, i) => v === given[i])
      ),
      false,
    );
    // the one of the caller is left as it is
    assertEquals(seed, given);
    signer.destroy();
  });

  DETAILED_PARAMS.forEach((p) =>
    it(`${p.name} should leave nothing behind after the internal interfaces`, async () => {
      const ctx = createTestableSlhDsa(p.alg);
      const [pk, sk] = await ctx.generateKeyPair();
      const signer = await ctx.createSigner(sk);
      const verifier = await ctx.createVerifier(pk);
      const pair = { signer, verifier };
      const m = new Uint8Array(40).fill(0x5a);

      const sig = signer.signInternal(m, new Uint8Array(p.n));
      assertCleared(pair, p.id);
      assertEquals(verifier.verifyInternal(sig, m), true);
      assertCleared(pair, p.id);
      assertEquals(verifier.verifyInternal(sig, m.subarray(1)), false);
      assertCleared(pair, p.id);
    })
  );
});
