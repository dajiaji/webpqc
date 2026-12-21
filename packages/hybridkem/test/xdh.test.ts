import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import {
  createX25519Decapsulator,
  createX25519Encapsulator,
  deriveX25519KeyPair,
  HybridKemError,
  x25519,
  type X25519Options,
} from "../mod.ts";
import { notSupported, original, restore, stub } from "./subtle.ts";
import {
  bytesToHex,
  hexToBytes,
  JS,
  PQ_ENCAP_SEED_SIZE,
  PQ_SEED_SIZE,
  shake256,
  SUITES,
} from "./utils.ts";
import { loadVectors } from "./vectors.ts";

const SUITE = SUITES[0];
// Every way of the options in which X25519 works on every runtime.
const OPTIONS: [string, X25519Options | undefined][] = [
  ["no options", undefined],
  ["fallback", { fallback: x25519 }],
  ["fallback, forceFallback: false", {
    fallback: x25519,
    forceFallback: false,
  }],
  ["fallback, forceFallback: true", JS],
];
const isX25519 = (name: string) => name === "X25519";
const NO_X25519 =
  "X25519 of the Web Cryptography API is not available: pass the option fallback";

const P = 2n ** 255n - 19n;

function le(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

const BASE = le(9n);
const ZERO = new Uint8Array(32);
const LOW_ORDER = [
  0n,
  1n,
  325606250916557431795983626356110631294008115727848805560023387167927233504n,
  39382357235489614581723060781553021112529911719440698176882885853963445705823n,
  P - 1n,
  P,
  P + 1n,
].flatMap((n) => [le(n), le(n | (1n << 255n))]);

const random = (size = 32) => crypto.getRandomValues(new Uint8Array(size));

/** X25519 of the package, which tells how many times it is called. */
function spy(): { calls: number; x25519: typeof x25519 } {
  const s = {
    calls: 0,
    x25519: (k: Uint8Array, u: Uint8Array) => {
      s.calls++;
      return x25519(k, u);
    },
  };
  return s;
}

describe("X25519 as a component", () => {
  afterEach(restore);

  it("should tell the hybrid KEM which it belongs to", () => {
    for (
      const fn of [
        deriveX25519KeyPair,
        createX25519Encapsulator,
        createX25519Decapsulator,
      ]
    ) {
      // draft-irtf-cfrg-concrete-hybrid-kems-04, Sections 3 and 4.1
      assertEquals(fn.hybrid, {
        name: "MLKEM768-X25519",
        label: "\\.//^\\",
        pqSeedSize: 64,
        pqPublicKeySize: 1184,
        pqCiphertextSize: 1088,
        pqEncapSeedSize: 32,
        tSeedSize: 32,
        tPublicKeySize: 32,
        // Node.js: see ./native.test.ts
        node: [[24, 23], [26, 12]],
      });
    }
  });

  for (const [what, opts] of OPTIONS) {
    describe(what, () => {
      it("should match the traditional part of the test vectors", async () => {
        const vectors = await loadVectors(SUITE.name);
        assertEquals(vectors.length, 10);
        for (const v of vectors) {
          // expandDecapsKeyG: the seed of X25519 follows the one of ML-KEM
          const seedT = shake256(hexToBytes(v.seed), PQ_SEED_SIZE + 32)
            .subarray(PQ_SEED_SIZE);
          assertEquals(bytesToHex(seedT), v.decapsulation_key_t);
          const ekT = v.encapsulation_key.slice(2 * SUITE.pqPkSize);
          const ctT = v.ciphertext.slice(2 * SUITE.pqCtSize);

          const [pk, sk] = await deriveX25519KeyPair(seedT, opts);
          assertEquals(bytesToHex(pk), ekT);
          assertEquals(sk, seedT);

          const sender = await createX25519Encapsulator(pk, opts);
          const [ct, ss] = await sender.encap({
            seed: hexToBytes(v.randomness).subarray(PQ_ENCAP_SEED_SIZE),
          });
          assertEquals(bytesToHex(ct), ctT);

          const recipient = await createX25519Decapsulator(seedT, opts);
          assertEquals(bytesToHex(recipient.publicKey), ekT);
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
        }
      });

      // RFC 7748, Section 6.1
      it("should match the Diffie-Hellman test vector of RFC 7748", async () => {
        const a = hexToBytes(
          "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        );
        const pkA =
          "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        const b = hexToBytes(
          "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        );
        const pkB =
          "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
        const k =
          "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

        const [pk, sk] = await deriveX25519KeyPair(b, opts);
        assertEquals(bytesToHex(pk), pkB);
        assertEquals(sk, b);
        // Alice encapsulates with her private key as the seed.
        const sender = await createX25519Encapsulator(pk, opts);
        const [ct, ss] = await sender.encap({ seed: a });
        assertEquals(bytesToHex(ct), pkA);
        assertEquals(bytesToHex(ss), k);
        const recipient = await createX25519Decapsulator(b, opts);
        assertEquals(bytesToHex(recipient.publicKey), pkB);
        assertEquals(bytesToHex(await recipient.decap(ct)), k);
        recipient.destroy();
      });

      it("should encapsulate what the decapsulator gets", async () => {
        const [pk, sk] = await deriveX25519KeyPair(random(), opts);
        const sender = await createX25519Encapsulator(pk, opts);
        const recipient = await createX25519Decapsulator(sk, opts);
        const js = await createX25519Decapsulator(sk, JS);
        const [ct1, ss1] = await sender.encap();
        const [ct2, ss2] = await sender.encap();
        assertEquals(ct1.length, 32);
        assertEquals(ss1.length, 32);
        assertNotEquals(ct1, ct2);
        assertNotEquals(ss1, ss2);
        assertEquals(await recipient.decap(ct1), ss1);
        assertEquals(await recipient.decap(ct2), ss2);
        assertEquals(await js.decap(ct1), ss1);
        recipient.destroy();
        js.destroy();
      });

      it("should give zero for a u-coordinate of low order", async () => {
        const seed = random();
        const recipient = await createX25519Decapsulator(seed, opts);
        for (const u of LOW_ORDER) {
          const hex = bytesToHex(u);
          // as a ciphertext
          assertEquals(await recipient.decap(u), ZERO, hex);
          // and as a public key
          const sender = await createX25519Encapsulator(u, opts);
          const [ct1, ss1] = await sender.encap();
          assertEquals(ct1.length, 32, hex);
          assertNotEquals(ct1, ZERO, hex);
          assertEquals(ss1, ZERO, hex);
          const [ct2, ss2] = await sender.encap({ seed });
          assertEquals(ct2, recipient.publicKey, hex);
          assertEquals(ss2, ZERO, hex);
        }
        recipient.destroy();
      });

      it("should take a u-coordinate as X25519 of RFC 7748 does", async () => {
        const seed = random();
        const recipient = await createX25519Decapsulator(seed, opts);
        const cases = [
          // not canonical: 2^255 - 19 + n, which is n
          le(P + 2n),
          le(P + 3n),
          le(P + 18n),
          // the bit which is not of the u-coordinate
          le(9n | (1n << 255n)),
          new Uint8Array(32).fill(0xff),
          // canonical
          le(2n),
          le(P - 2n),
          x25519(random(), BASE),
        ];
        for (const u of cases) {
          const hex = bytesToHex(u);
          const expected = x25519(seed, u);
          assertNotEquals(expected, ZERO, hex);
          assertEquals(await recipient.decap(u), expected, hex);
          const sender = await createX25519Encapsulator(u, opts);
          const [ct, ss] = await sender.encap({ seed });
          assertEquals(ct, recipient.publicKey, hex);
          assertEquals(ss, expected, hex);
        }
        recipient.destroy();
      });

      it("should use the arguments as they are when called", async () => {
        const seed = random();
        const [pk] = await deriveX25519KeyPair(seed, opts);
        const expected = x25519(seed, pk);

        // the public key, the seed and the ciphertext, reused after the call
        const pkBuf = pk.slice();
        const creatingSender = createX25519Encapsulator(pkBuf, opts);
        pkBuf.fill(0);
        const sender = await creatingSender;

        const seedBuf = seed.slice();
        const encapsulating = sender.encap({ seed: seedBuf });
        seedBuf.fill(0);
        const [ct, ss] = await encapsulating;
        assertEquals(ct, pk);
        assertEquals(ss, expected);

        const skBuf = seed.slice();
        const creatingRecipient = createX25519Decapsulator(skBuf, opts);
        skBuf.fill(0);
        const recipient = await creatingRecipient;
        assertEquals(recipient.publicKey, pk);

        const ctBuf = ct.slice();
        const decapsulating = recipient.decap(ctBuf);
        ctBuf.fill(0);
        assertEquals(await decapsulating, expected);
        recipient.destroy();
      });

      it("should return a private key which is a copy of the seed", async () => {
        const seed = random();
        const [, sk] = await deriveX25519KeyPair(seed, opts);
        assertEquals(sk, seed);
        sk.fill(0);
        assertNotEquals(seed, ZERO);
      });

      it("should make decap reject after destroy", async () => {
        const seed = random();
        const recipient = await createX25519Decapsulator(seed, opts);
        const pk = recipient.publicKey.slice();
        recipient.destroy();
        recipient.destroy();
        await assertRejects(
          () => recipient.decap(pk),
          HybridKemError,
          "the decapsulator has been destroyed",
        );
        assertEquals(recipient.publicKey, pk);
      });

      it("should reject what is not 32 octets", async () => {
        const ok = random();
        const sender = await createX25519Encapsulator(BASE, opts);
        const recipient = await createX25519Decapsulator(ok, opts);
        for (
          const [bad, message] of [
            [new Uint8Array(31), "must be 32 octets in length"],
            [new Uint8Array(33), "must be 32 octets in length"],
            [new Uint8Array(0), "must be 32 octets in length"],
            [new Uint16Array(16), "must be a Uint8Array"],
            [ok.buffer, "must be a Uint8Array"],
            [Array.from(ok), "must be a Uint8Array"],
            ["00".repeat(32), "must be a Uint8Array"],
            [null, "must be a Uint8Array"],
          ] as [Uint8Array, string][]
        ) {
          await assertRejects(
            () => deriveX25519KeyPair(bad, opts),
            HybridKemError,
            `seed ${message}`,
          );
          await assertRejects(
            () => createX25519Encapsulator(bad, opts),
            HybridKemError,
            `pk ${message}`,
          );
          await assertRejects(
            () => createX25519Decapsulator(bad, opts),
            HybridKemError,
            `seed ${message}`,
          );
          await assertRejects(
            () => sender.encap({ seed: bad }),
            HybridKemError,
            `seed ${message}`,
          );
          await assertRejects(
            () => recipient.decap(bad),
            HybridKemError,
            `ct ${message}`,
          );
        }
        // undefined is no key either, though no seed for encap
        const missing = undefined as unknown as Uint8Array;
        await assertRejects(
          () => deriveX25519KeyPair(missing, opts),
          HybridKemError,
        );
        await assertRejects(
          () => createX25519Encapsulator(missing, opts),
          HybridKemError,
        );
        await assertRejects(
          () => createX25519Decapsulator(missing, opts),
          HybridKemError,
        );
        await assertRejects(() => recipient.decap(missing), HybridKemError);
        recipient.destroy();
      });
    });
  }

  describe("fallback and forceFallback", () => {
    /** Derives, encapsulates with and without a seed, and decapsulates. */
    async function run(opts?: X25519Options): Promise<void> {
      const seed = random();
      const [pk, sk] = await deriveX25519KeyPair(seed, opts);
      assertEquals(pk, x25519(seed, BASE));
      const sender = await createX25519Encapsulator(pk, opts);
      const recipient = await createX25519Decapsulator(sk, opts);
      const [ct1, ss1] = await sender.encap();
      assertEquals(await recipient.decap(ct1), ss1);
      assertEquals(ss1, x25519(seed, ct1));
      const k = random();
      const [ct2, ss2] = await sender.encap({ seed: k });
      assertEquals(ct2, x25519(k, BASE));
      assertEquals(ss2, x25519(k, pk));
      assertEquals(await recipient.decap(ct2), ss2);
      recipient.destroy();
    }

    /** The calls of the Web Cryptography API for X25519. */
    function count(): { calls: number }[] {
      return [
        stub("importKey", isX25519),
        stub("generateKey", isX25519),
        stub("deriveBits", isX25519),
        stub("exportKey", isX25519),
      ];
    }

    const total = (counters: { calls: number }[]) =>
      counters.reduce((sum, c) => sum + c.calls, 0);

    it("should reject an invalid forceFallback", async () => {
      for (const forceFallback of ["yes", "false", 1, 0, {}, null]) {
        const invalid = { fallback: x25519, forceFallback } as X25519Options;
        const message = "forceFallback must be a boolean";
        await assertRejects(
          () => deriveX25519KeyPair(random(), invalid),
          HybridKemError,
          message,
        );
        await assertRejects(
          () => createX25519Encapsulator(BASE, invalid),
          HybridKemError,
          message,
        );
        await assertRejects(
          () => createX25519Decapsulator(random(), invalid),
          HybridKemError,
          message,
        );
      }
    });

    it("should use the Web Cryptography API, and not the fallback, where it has X25519", async () => {
      // Every runtime which the tests run on has it.
      for (const forceFallback of [undefined, false]) {
        const counters = count();
        const s = spy();
        await run({ fallback: s.x25519, forceFallback });
        assertEquals(s.calls, 0, `${forceFallback}`);
        assertNotEquals(total(counters), 0, `${forceFallback}`);
        restore();

        // and without the fallback
        await run(forceFallback === undefined ? undefined : { forceFallback });
      }
    });

    it("should read each option once", async () => {
      for (const forceFallback of [undefined, false, true]) {
        const reads = { fallback: 0, forceFallback: 0 };
        const opts = {
          get fallback() {
            reads.fallback++;
            return x25519;
          },
          get forceFallback() {
            reads.forceFallback++;
            return forceFallback;
          },
        };
        const seed = random();
        const [pk, sk] = await deriveX25519KeyPair(seed, opts);
        assertEquals(reads, { fallback: 1, forceFallback: 1 });
        // when it is created, and not again when it is used
        const sender = await createX25519Encapsulator(pk, opts);
        assertEquals(reads, { fallback: 2, forceFallback: 2 });
        await sender.encap();
        await sender.encap({ seed: random() });
        const recipient = await createX25519Decapsulator(sk, opts);
        assertEquals(reads, { fallback: 3, forceFallback: 3 });
        await recipient.decap(pk);
        recipient.destroy();
        assertEquals(reads, { fallback: 3, forceFallback: 3 });
      }
    });

    it("should not export the private key of an encapsulation", async () => {
      const sender = await createX25519Encapsulator(BASE);
      const [importKey, generateKey, deriveBits, exportKey] = count();
      const [ct, ss] = await sender.encap();
      assertEquals(ct.length, 32);
      assertEquals(ss.length, 32);
      // a key pair which is not extractable, whose public key is exported
      assertEquals(generateKey.calls, 1);
      assertEquals(deriveBits.calls, 1);
      assertEquals(exportKey.calls, 1);
      assertEquals(importKey.calls, 0);
    });

    it("should use the fallback only if forceFallback is true", async () => {
      const counters = count();
      const s = spy();
      await run({ fallback: s.x25519, forceFallback: true });
      assertNotEquals(s.calls, 0);
      assertEquals(total(counters), 0);
    });

    it("should reject forceFallback without a fallback", async () => {
      const counters = count();
      const opts = { forceFallback: true };
      const message = "forceFallback needs the option fallback";
      await assertRejects(
        () => deriveX25519KeyPair(random(), opts),
        HybridKemError,
        message,
      );
      // when it is created, not when it is first used
      await assertRejects(
        () => createX25519Encapsulator(BASE, opts),
        HybridKemError,
        message,
      );
      await assertRejects(
        () => createX25519Decapsulator(random(), opts),
        HybridKemError,
        message,
      );
      assertEquals(total(counters), 0);
    });

    it("should fall back where the runtime has no X25519", async () => {
      for (const forceFallback of [undefined, false]) {
        const importKey = stub("importKey", isX25519, notSupported);
        const generateKey = stub("generateKey", isX25519, notSupported);
        const deriveBits = stub("deriveBits", isX25519, notSupported);
        const s = spy();
        await run({ fallback: s.x25519, forceFallback });
        assertNotEquals(s.calls, 0, `${forceFallback}`);
        assertNotEquals(importKey.calls, 0, `${forceFallback}`);
        // What is not imported is not used.
        assertEquals(generateKey.calls, 0, `${forceFallback}`);
        assertEquals(deriveBits.calls, 0, `${forceFallback}`);
        restore();
      }
    });

    // A runtime which has a part of X25519 only.
    const partial: [string, () => void][] = [
      ["no public key", () =>
        stub(
          "importKey",
          isX25519,
          (args) =>
            args[0] === "raw"
              ? notSupported()
              : original("importKey")!.apply(crypto.subtle, args),
        )],
      ["no deriveBits", () => stub("deriveBits", isX25519, notSupported)],
    ];

    it("should fall back for what the runtime does not do of X25519", async () => {
      for (const [what, fail] of partial) {
        for (const forceFallback of [undefined, false]) {
          fail();
          const s = spy();
          await run({ fallback: s.x25519, forceFallback });
          assertNotEquals(s.calls, 0, what);
          restore();
        }
      }
    });

    it("should reject what the runtime does not do of X25519, without a fallback", async () => {
      const seed = random();
      const pk = x25519(seed, BASE);
      for (const [what, fail] of partial) {
        fail();
        await assertRejects(
          () => deriveX25519KeyPair(seed),
          HybridKemError,
          undefined,
          what,
        );
        await assertRejects(
          () => createX25519Decapsulator(seed),
          HybridKemError,
          undefined,
          what,
        );
        await assertRejects(
          async () => {
            // when it is created, or when it is used
            const sender = await createX25519Encapsulator(pk);
            await sender.encap({ seed: random() });
          },
          HybridKemError,
          undefined,
          what,
        );
        restore();
      }
    });

    it("should not import a scalar where the public key is not imported", async () => {
      const seed = random();
      const pk = x25519(seed, BASE);
      partial[0][1]();
      const s = spy();
      const sender = await createX25519Encapsulator(pk, { fallback: s.x25519 });
      restore();
      // The runtime would take the scalar now, and has nothing to multiply.
      const importKey = stub("importKey", isX25519);
      const generateKey = stub("generateKey", isX25519);
      const [ct, ss] = await sender.encap();
      assertEquals(ss, x25519(seed, ct));
      const k = random();
      assertEquals(await sender.encap({ seed: k }), [
        x25519(k, BASE),
        x25519(k, pk),
      ]);
      assertEquals(importKey.calls, 0);
      assertEquals(generateKey.calls, 0);
      assertEquals(s.calls, 4);
    });

    it("should fall back for the u-coordinate which the runtime fails", async () => {
      const seed = random();
      const u = x25519(random(), BASE);
      const s = spy();
      const recipient = await createX25519Decapsulator(seed, {
        fallback: s.x25519,
      });
      assertEquals(s.calls, 0);
      let failing = true;
      const deriveBits = stub(
        "deriveBits",
        isX25519,
        (args) =>
          failing
            ? Promise.reject(new DOMException("no", "OperationError"))
            : original("deriveBits")!.apply(crypto.subtle, args),
      );
      assertEquals(await recipient.decap(u), x25519(seed, u));
      assertEquals(deriveBits.calls, 1);
      assertEquals(s.calls, 1);
      // The next one is the runtime's again.
      failing = false;
      assertEquals(await recipient.decap(u), x25519(seed, u));
      assertEquals(deriveBits.calls, 2);
      assertEquals(s.calls, 1);
      recipient.destroy();
    });

    it("should not fall back with a scalar which is erased", async () => {
      const seed = random();
      const u = x25519(random(), BASE);
      for (const fallback of [undefined, spy()]) {
        const recipient = await createX25519Decapsulator(seed, {
          fallback: fallback?.x25519,
        });
        // The runtime fails after destroy() is called.
        stub(
          "deriveBits",
          isX25519,
          () =>
            new Promise((_, reject) =>
              setTimeout(() => reject(new Error("failure")), 0)
            ),
        );
        const decapsulating = recipient.decap(u);
        recipient.destroy();
        // with or without a fallback, and not with what the runtime says
        await assertRejects(
          () => decapsulating,
          HybridKemError,
          "the decapsulator has been destroyed",
        );
        assertEquals(fallback?.calls ?? 0, 0);
        await assertRejects(
          () => recipient.decap(u),
          HybridKemError,
          "the decapsulator has been destroyed",
        );
        restore();
      }
    });

    it("should take a point of low order which the runtime does not import", async () => {
      // as Firefox, which rejects it when it is imported, and not when
      // X25519 is done with it
      const rejected = stub("importKey", isX25519, (args) => {
        const u = args[1] as Uint8Array;
        if (
          args[0] === "raw" &&
          LOW_ORDER.some((low) => bytesToHex(low) === bytesToHex(u))
        ) {
          return Promise.reject(new DOMException("no", "DataError"));
        }
        return original("importKey")!.apply(crypto.subtle, args);
      });
      const seed = random();
      // without a fallback: the runtime has X25519
      const recipient = await createX25519Decapsulator(seed);
      for (const u of LOW_ORDER) {
        const hex = bytesToHex(u);
        assertEquals(await recipient.decap(u), ZERO, hex);
        const sender = await createX25519Encapsulator(u);
        const [ct1, ss1] = await sender.encap();
        assertEquals(ct1.length, 32, hex);
        assertNotEquals(ct1, ZERO, hex);
        assertEquals(ss1, ZERO, hex);
        const [ct2, ss2] = await sender.encap({ seed });
        assertEquals(ct2, recipient.publicKey, hex);
        assertEquals(ss2, ZERO, hex);
      }
      recipient.destroy();
      // the keys which were imported are not of low order
      assertNotEquals(rejected.calls, 0);
    });

    it("should use a scalar where the runtime generates no key pair", async () => {
      const seed = random();
      const [pk] = await deriveX25519KeyPair(seed);
      const s = spy();
      for (const opts of [undefined, { fallback: s.x25519 }]) {
        const sender = await createX25519Encapsulator(pk, opts);
        const generateKey = stub("generateKey", isX25519, notSupported);
        const importKey = stub("importKey", isX25519);
        const [ct, ss] = await sender.encap();
        assertEquals(ss, x25519(seed, ct));
        assertEquals(generateKey.calls, 1);
        // the scalar and the base point are in the Web Cryptography API,
        // which has the rest
        assertEquals(importKey.calls, 2);
        assertEquals(s.calls, 0);
        restore();
      }
    });

    it("should reject where the runtime has no X25519, without a fallback", async () => {
      for (const opts of [undefined, {}, { forceFallback: false }]) {
        stub("importKey", isX25519, notSupported);
        stub("generateKey", isX25519, notSupported);
        await assertRejects(
          () => deriveX25519KeyPair(random(), opts),
          HybridKemError,
          NO_X25519,
        );
        await assertRejects(
          () => createX25519Encapsulator(BASE, opts),
          HybridKemError,
          NO_X25519,
        );
        await assertRejects(
          () => createX25519Decapsulator(random(), opts),
          HybridKemError,
          NO_X25519,
        );
        restore();
      }
    });

    it("should reject what is not a function as the fallback", async () => {
      const counters = count();
      const message = "fallback must be X25519 in TypeScript: a function";
      for (const bad of ["x25519", 1, {}, null, true]) {
        // whether it would be used or not
        for (const forceFallback of [undefined, false, true]) {
          const opts = {
            fallback: bad,
            forceFallback,
          } as unknown as X25519Options;
          await assertRejects(
            () => deriveX25519KeyPair(random(), opts),
            HybridKemError,
            message,
          );
          await assertRejects(
            () => createX25519Encapsulator(BASE, opts),
            HybridKemError,
            message,
          );
          await assertRejects(
            () => createX25519Decapsulator(random(), opts),
            HybridKemError,
            message,
          );
        }
      }
      assertEquals(total(counters), 0);
    });

    it("should reject an output of x25519 which is not 32 octets", async () => {
      for (
        const [bad, message] of [
          [new Uint8Array(31), "must be 32 octets in length"],
          [new Uint8Array(64), "must be 32 octets in length"],
          [Array.from(ZERO), "must be a Uint8Array"],
          [undefined, "must be a Uint8Array"],
        ] as [Uint8Array, string][]
      ) {
        const opts = { fallback: () => bad, forceFallback: true };
        await assertRejects(
          () => deriveX25519KeyPair(random(), opts),
          HybridKemError,
          `the output of x25519 ${message}`,
        );
        await assertRejects(
          () => createX25519Decapsulator(random(), opts),
          HybridKemError,
          `the output of x25519 ${message}`,
        );
        const sender = await createX25519Encapsulator(BASE, opts);
        await assertRejects(
          () => sender.encap(),
          HybridKemError,
          `the output of x25519 ${message}`,
        );
      }
    });

    it("should wrap what x25519 throws", async () => {
      const opts = {
        fallback: () => {
          throw new TypeError("broken");
        },
        forceFallback: true,
      };
      await assertRejects(
        () => deriveX25519KeyPair(random(), opts),
        HybridKemError,
        "broken",
      );
    });

    it("should not ask x25519 for a u-coordinate of low order", async () => {
      // such as the one of hpke-js, which throws for it
      const s = spy();
      const opts = { fallback: s.x25519, forceFallback: true };
      const recipient = await createX25519Decapsulator(random(), opts);
      const calls = s.calls;
      for (const u of LOW_ORDER) {
        assertEquals(await recipient.decap(u), ZERO);
      }
      assertEquals(s.calls, calls);
      recipient.destroy();
    });
  });
});
