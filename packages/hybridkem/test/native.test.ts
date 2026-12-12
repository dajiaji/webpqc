import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import {
  createHybridKemDecapsulator,
  createHybridKemEncapsulator,
  type CreateKemDecapsulator,
  deriveHybridKemKeyPair,
  type DeriveKemKeyPair,
  generateHybridKemKeyPair,
  HybridKemError,
  type WebCryptoOption,
  type X25519CreateOptions,
} from "../mod.ts";
import { nativeByDefault } from "../src/native.ts";
import { notSupported, original, remove, restore, stub } from "./subtle.ts";
import {
  PQ_ENCAP_SEED_SIZE,
  referenceDecap,
  referenceEncap,
  type Suite,
  SUITES,
} from "./utils.ts";

// What each hybrid KEM tells of itself, by its name.
const PARAMS = Object.fromEntries(
  SUITES.map((s) => [s.name, s.deriveT.hybrid]),
);
const NAMES = Object.keys(PARAMS);
const random = (size: number) => crypto.getRandomValues(new Uint8Array(size));

/** A key of the hybrid KEM which the tests put in the runtime. */
interface FakeKey {
  format: string;
  data: Uint8Array;
  algorithm: unknown;
  extractable: unknown;
  usages: unknown;
}

/** An ArrayBuffer of the octets, as the Web Cryptography API returns. */
const bufferOf = (v: Uint8Array) => v.slice().buffer;

/**
 * Makes the runtime one which has the hybrid KEM: the components, behind the
 * methods of the Web Cryptography API. The runtimes which have it do the
 * same, so that the tests run alike on every one.
 */
function fakeNative(s: Suite) {
  const isHybrid = (name: string) => name === s.name;
  const keys: FakeKey[] = [];
  const importKey = stub("importKey", isHybrid, (args) => {
    const key: FakeKey = {
      format: args[0] as string,
      data: (args[1] as Uint8Array).slice(),
      algorithm: args[2],
      extractable: args[3],
      usages: args[4],
    };
    keys.push(key);
    return Promise.resolve(key);
  });
  const encapsulateBits = stub("encapsulateBits", isHybrid, async (args) => {
    const [ct, ss] = await referenceEncap(s, (args[1] as FakeKey).data);
    return { ciphertext: bufferOf(ct), sharedKey: bufferOf(ss) };
  });
  const decapsulateBits = stub("decapsulateBits", isHybrid, async (args) => {
    const sk = (args[1] as FakeKey).data;
    // The ciphertext is read after the call returned, as a runtime may.
    await new Promise((resolve) => setTimeout(resolve, 0));
    return bufferOf(await referenceDecap(s, sk, args[2] as Uint8Array));
  });
  return { keys, importKey, encapsulateBits, decapsulateBits };
}

/** Whether the runtime itself has the hybrid KEM. */
async function hasNative(s: Suite): Promise<boolean> {
  const importKey = original("importKey");
  if (
    importKey === undefined ||
    typeof original("encapsulateBits") !== "function"
  ) {
    return false;
  }
  try {
    await importKey.call(
      crypto.subtle,
      "raw-public",
      (await generateHybridKemKeyPair(s.derivePq, s.deriveT, s.js))[0],
      { name: s.name },
      false,
      ["encapsulateBits"],
    );
    return true;
  } catch {
    return false;
  }
}

describe("nativeByDefault", () => {
  it("should be true for the runtimes other than Node.js", () => {
    const node = { versions: { node: "24.3.0" } };
    for (const name of NAMES) {
      assertEquals(nativeByDefault(PARAMS[name], {}), true);
      // Bun and Deno have process.versions.node as well
      assertEquals(
        nativeByDefault(PARAMS[name], { process: node, Bun: {} }),
        true,
      );
      assertEquals(
        nativeByDefault(PARAMS[name], { process: node, Deno: {} }),
        true,
      );
      // so do LLRT ("0.0.0") and Cloudflare Workers
      const llrt = { versions: { node: "0.0.0", llrt: "0.10.0-beta" } };
      assertEquals(nativeByDefault(PARAMS[name], { process: llrt }), true);
      const navigator = { userAgent: "Cloudflare-Workers" };
      assertEquals(
        nativeByDefault(PARAMS[name], { process: node, navigator }),
        true,
      );
      // Cloudflare Workers without navigator (no_global_navigator)
      const Cloudflare = { compatibilityFlags: {} };
      assertEquals(
        nativeByDefault(PARAMS[name], { process: node, Cloudflare }),
        true,
      );
    }
  });

  it("should be false for Node.js which warns of the hybrid KEM, or has none", () => {
    for (
      const v of [
        "20.20.2",
        "22.23.5",
        "24.0.0",
        "24.22.3",
        "25.9.0",
        "26.0.0",
        "26.11.1",
      ]
    ) {
      for (const name of NAMES) {
        const g = { process: { versions: { node: v } } };
        assertEquals(nativeByDefault(PARAMS[name], g), false, `${name} ${v}`);
      }
    }
  });

  it("should take the versions of Node.js from the hybrid KEM", () => {
    const g = (v: string) => ({ process: { versions: { node: v } } });
    // none
    for (const node of [undefined, []]) {
      for (const v of ["20.0.0", "26.14.0", "99.0.0"]) {
        assertEquals(nativeByDefault({ node }, g(v)), false, v);
      }
    }
    // one, and the major versions after it
    const one = { node: [[28, 3]] as const };
    for (const v of ["26.14.0", "27.9.0", "28.0.0", "28.2.9"]) {
      assertEquals(nativeByDefault(one, g(v)), false, v);
    }
    for (const v of ["28.3.0", "28.10.0", "29.0.0", "100.0.0"]) {
      assertEquals(nativeByDefault(one, g(v)), true, v);
    }
    // not the major versions in between
    const two = { node: [[24, 23], [26, 12]] as const };
    for (const v of ["23.99.0", "24.22.9", "25.0.0", "25.99.0", "26.11.9"]) {
      assertEquals(nativeByDefault(two, g(v)), false, v);
    }
    for (const v of ["24.23.0", "24.100.0", "26.12.0", "27.0.0"]) {
      assertEquals(nativeByDefault(two, g(v)), true, v);
    }
  });

  it("should be true for Node.js which does not warn of the hybrid KEM", () => {
    for (
      const v of [
        "24.23.0",
        "24.30.1",
        "26.12.0",
        "26.14.0",
        "27.0.0",
        "30.1.0",
      ]
    ) {
      const g = { process: { versions: { node: v } } };
      assertEquals(nativeByDefault(PARAMS["MLKEM768-X25519"], g), true, v);
      // Node.js warns of them in every version so far
      assertEquals(nativeByDefault(PARAMS["MLKEM768-P256"], g), false, v);
      assertEquals(nativeByDefault(PARAMS["MLKEM1024-P384"], g), false, v);
    }
  });
});

SUITES.forEach((s) => {
  const isHybrid = (name: string) => name === s.name;
  const pkSize = s.pqPkSize + s.tPkSize;
  const ctSize = s.pqCtSize + s.tPkSize;
  // Every value of the option which the hybrid KEM works with.
  const OPTIONS: (WebCryptoOption | undefined)[] = s.js === undefined
    ? [true, "auto", undefined]
    : [false, true, "auto", undefined];
  const optsOf = (
    useWebCrypto: WebCryptoOption | undefined,
  ): X25519CreateOptions | undefined =>
    useWebCrypto === false
      ? s.js
      : useWebCrypto === undefined
      ? undefined
      : { useWebCrypto };
  /** Whether the option has the hybrid KEM of the runtime used. */
  const delegates = (useWebCrypto: WebCryptoOption | undefined) =>
    useWebCrypto === true ||
    (useWebCrypto !== false && nativeByDefault(s.deriveT.hybrid));

  const generate = () => generateHybridKemKeyPair(s.derivePq, s.deriveT);
  const createEncapsulator = (pk: Uint8Array, opts?: X25519CreateOptions) =>
    createHybridKemEncapsulator(
      pk,
      s.createPqEncapsulator,
      s.createTEncapsulator,
      opts,
    );
  const createDecapsulator = (
    sk: Uint8Array,
    opts?: X25519CreateOptions,
    createPq: CreateKemDecapsulator = s.createPqDecapsulator,
  ) => createHybridKemDecapsulator(sk, createPq, s.createTDecapsulator, opts);

  /** The function of ML-KEM, which tells how many times it is called. */
  function countingPq(): { calls: number; create: CreateKemDecapsulator } {
    const c = {
      calls: 0,
      create: ((sk, opts) => {
        c.calls++;
        return s.createPqDecapsulator(sk, opts);
      }) as CreateKemDecapsulator,
    };
    return c;
  }

  describe(`${s.name} with useWebCrypto`, () => {
    afterEach(restore);

    it("should delegate to the hybrid KEM of the runtime unless useWebCrypto is false", async () => {
      const [pk, sk] = await generate();
      for (const option of OPTIONS) {
        const native = fakeNative(s);
        const opts = optsOf(option);
        const pq = countingPq();
        const sender = await createEncapsulator(pk, opts);
        const recipient = await createDecapsulator(sk, opts, pq.create);
        const [ct, ss] = await sender.encap();
        assertEquals(ct.length, ctSize);
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(await referenceDecap(s, sk, ct), ss);

        const expected = delegates(option);
        assertEquals(native.importKey.calls, expected ? 2 : 0, `${option}`);
        assertEquals(native.encapsulateBits.calls, expected ? 1 : 0);
        assertEquals(native.decapsulateBits.calls, expected ? 2 : 0);
        // The components of the private key are not created if not needed.
        assertEquals(pq.calls, expected ? 0 : 1, `${option}`);
        if (expected) {
          // the keys as they are, which are not to be extracted
          assertEquals(native.keys, [
            {
              format: "raw-public",
              data: pk,
              algorithm: { name: s.name },
              extractable: false,
              usages: ["encapsulateBits"],
            },
            {
              format: "raw-seed",
              data: sk,
              algorithm: { name: s.name },
              extractable: false,
              usages: ["decapsulateBits"],
            },
          ]);
        }
        recipient.destroy();
        restore();
      }
    });

    it("should not delegate an encapsulation with a seed", async () => {
      const [pk, sk] = await generate();
      const native = fakeNative(s);
      const opts = { useWebCrypto: true };
      const sender = await createEncapsulator(pk, opts);
      const seed = random(PQ_ENCAP_SEED_SIZE + s.tSeedSize);
      const [ct, ss] = await sender.encap({ seed });
      assertEquals(native.encapsulateBits.calls, 0);
      assertEquals([ct, ss], await sender.encap({ seed }));
      assertEquals(await referenceDecap(s, sk, ct), ss);
      // and the next one without a seed is delegated
      await sender.encap();
      assertEquals(native.encapsulateBits.calls, 1);
    });

    it("should check the parts of a public key which is delegated", async () => {
      const [pk] = await generate();
      const native = fakeNative(s);
      const opts = { useWebCrypto: true };
      // ML-KEM: a coefficient which is not reduced
      const bad = pk.slice();
      bad[0] = 0xff;
      bad[1] |= 0x0f;
      await assertRejects(() => createEncapsulator(bad, opts), HybridKemError);
      await assertRejects(
        () => createEncapsulator(pk.subarray(1), opts),
        HybridKemError,
        `pk must be ${pkSize} octets in length`,
      );
      assertEquals(native.importKey.calls, 0);
    });

    it("should use the ciphertext as it is when called, also for the fallback", async () => {
      const [pk, sk] = await generate();
      const [ct, ss] = await (await createEncapsulator(pk)).encap();
      for (const failing of [false, true]) {
        const native = fakeNative(s);
        if (failing) {
          stub(
            "decapsulateBits",
            isHybrid,
            () =>
              new Promise((_, reject) =>
                setTimeout(() => reject(new Error("failure")), 0)
              ),
          );
        }
        const recipient = await createDecapsulator(sk, { useWebCrypto: true });
        const buf = ct.slice();
        const decapsulating = recipient.decap(buf);
        buf.fill(0);
        assertEquals(await decapsulating, ss);
        assertEquals(native.decapsulateBits.calls, failing ? 0 : 1);
        recipient.destroy();
        restore();
      }
    });

    it("should not touch the hybrid KEM of the runtime if it is not to be used", async () => {
      const [pk, sk] = await generate();
      for (const option of OPTIONS) {
        if (delegates(option)) continue;
        const importKey = stub("importKey", isHybrid);
        const opts = optsOf(option);
        await createEncapsulator(pk, opts);
        (await createDecapsulator(sk, opts)).destroy();
        assertEquals(importKey.calls, 0, `${option}`);
        restore();
      }
    });

    it("should fall back if the runtime does not implement the hybrid KEM", async () => {
      const [pk, sk] = await generate();
      // as the runtimes other than Node.js
      const importKey = stub("importKey", isHybrid, notSupported);
      const encap = stub("encapsulateBits", isHybrid);
      const decap = stub("decapsulateBits", isHybrid);
      const opts = { useWebCrypto: true };
      const pq = countingPq();
      const sender = await createEncapsulator(pk, opts);
      // The components of the private key are created at once.
      const recipient = await createDecapsulator(sk, opts, pq.create);
      assertEquals(pq.calls, 1);
      const [ct, ss] = await sender.encap();
      assertEquals(await recipient.decap(ct), ss);
      assertEquals(await referenceDecap(s, sk, ct), ss);
      assertEquals(importKey.calls, 2);
      assertEquals(encap.calls, 0);
      assertEquals(decap.calls, 0);
      assertEquals(pq.calls, 1);
      recipient.destroy();
    });

    it("should fall back if the runtime has no encapsulateBits()", async () => {
      const [pk, sk] = await generate();
      // as Firefox and WebKit, which have the Web Cryptography API
      const importKey = stub("importKey", isHybrid);
      for (const missing of ["encapsulateBits", "decapsulateBits"] as const) {
        fakeNative(s);
        remove(missing);
        const opts = { useWebCrypto: true };
        const sender = await createEncapsulator(pk, opts);
        const recipient = await createDecapsulator(sk, opts);
        const [ct, ss] = await sender.encap();
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(importKey.calls, 0, missing);
        recipient.destroy();
      }
    });

    it("should fall back for good if the runtime fails to encapsulate", async () => {
      const [pk, sk] = await generate();
      for (
        const fake of [
          () => Promise.reject(new Error("failure")),
          // what is not of the sizes of the hybrid KEM
          async () => {
            const [ct, ss] = await referenceEncap(s, pk);
            return {
              ciphertext: bufferOf(ct.subarray(1)),
              sharedKey: bufferOf(ss),
            };
          },
          async () => {
            const [ct, ss] = await referenceEncap(s, pk);
            return {
              ciphertext: bufferOf(ct),
              sharedKey: bufferOf(ss.subarray(1)),
            };
          },
          () => Promise.resolve({}),
          () => Promise.resolve(undefined),
        ]
      ) {
        fakeNative(s);
        const encap = stub("encapsulateBits", isHybrid, fake);
        const sender = await createEncapsulator(pk, { useWebCrypto: true });
        const [ct, ss] = await sender.encap();
        assertEquals(ct.length, ctSize);
        assertEquals(await referenceDecap(s, sk, ct), ss);
        assertEquals(encap.calls, 1);
        // It is not asked again.
        const [ct2, ss2] = await sender.encap();
        assertNotEquals(ct2, ct);
        assertEquals(await referenceDecap(s, sk, ct2), ss2);
        assertEquals(encap.calls, 1);
        restore();
      }
    });

    it("should fall back for the ciphertext which the runtime fails to decapsulate", async () => {
      const [pk, sk] = await generate();
      const [ct, ss] = await (await createEncapsulator(pk)).encap();
      for (
        const fake of [
          () => Promise.reject(new Error("failure")),
          // what is not a shared secret of the hybrid KEM
          () => Promise.resolve(new ArrayBuffer(31)),
          () => Promise.resolve(new ArrayBuffer(33)),
          () => Promise.resolve(undefined),
        ]
      ) {
        const native = fakeNative(s);
        let failing = true;
        const decap = stub(
          "decapsulateBits",
          isHybrid,
          (args) =>
            failing
              ? fake()
              : referenceDecap(s, sk, args[2] as Uint8Array).then(bufferOf),
        );
        const pq = countingPq();
        const recipient = await createDecapsulator(
          sk,
          { useWebCrypto: true },
          pq.create,
        );
        assertEquals(pq.calls, 0);
        // The components are created for it, once.
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(decap.calls, 2);
        assertEquals(pq.calls, 1);
        // Whoever sends such a ciphertext does not turn it off for the rest.
        failing = false;
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(decap.calls, 3);
        assertEquals(pq.calls, 1);
        assertEquals(native.decapsulateBits.calls, 0);
        recipient.destroy();
        restore();
      }
    });

    it("should reject as the components do what the runtime fails to decapsulate", async () => {
      const [pk, sk] = await generate();
      const [ct] = await (await createEncapsulator(pk)).encap();
      fakeNative(s);
      stub(
        "decapsulateBits",
        isHybrid,
        () => Promise.reject(new DOMException("no", "OperationError")),
      );
      const recipient = await createDecapsulator(sk, { useWebCrypto: true });
      await assertRejects(
        () => recipient.decap(ct.subarray(1)),
        HybridKemError,
        `ct must be ${ctSize} octets in length`,
      );
      if (s.js === undefined) {
        // a point which is not on the curve
        const bad = ct.slice();
        bad[bad.length - 1] ^= 1;
        await assertRejects(() => recipient.decap(bad), HybridKemError);
      }
      recipient.destroy();
    });

    it("should not use the key of the runtime after destroy", async () => {
      const [pk, sk] = await generate();
      const [ct, ss] = await (await createEncapsulator(pk)).encap();
      const native = fakeNative(s);
      const pq = countingPq();
      const recipient = await createDecapsulator(
        sk,
        { useWebCrypto: true },
        pq.create,
      );
      assertEquals(await recipient.decap(ct), ss);
      const decapsulating = recipient.decap(ct);
      recipient.destroy();
      const message = "the decapsulator has been destroyed";
      // What the runtime had begun is not returned either.
      await assertRejects(() => decapsulating, HybridKemError, message);
      await assertRejects(() => recipient.decap(ct), HybridKemError, message);
      assertEquals(native.decapsulateBits.calls, 2);
      assertEquals(pq.calls, 0);
    });

    it("should not create the components after destroy", async () => {
      const [pk, sk] = await generate();
      const [ct] = await (await createEncapsulator(pk)).encap();
      fakeNative(s);
      stub(
        "decapsulateBits",
        isHybrid,
        () =>
          new Promise((_, reject) =>
            setTimeout(() => reject(new Error("failure")), 0)
          ),
      );
      const pq = countingPq();
      const recipient = await createDecapsulator(
        sk,
        { useWebCrypto: true },
        pq.create,
      );
      // destroyed while the runtime is failing: there is no fallback
      const decapsulating = recipient.decap(ct);
      recipient.destroy();
      await assertRejects(
        () => decapsulating,
        HybridKemError,
        "the decapsulator has been destroyed",
      );
      assertEquals(pq.calls, 0);
    });

    it("should interoperate with the hybrid KEM of the runtime, if it has one", async () => {
      if (!(await hasNative(s))) return;
      const [pk, sk] = await generate();
      const opts = { useWebCrypto: true };
      const encap = stub("encapsulateBits", isHybrid);
      const decap = stub("decapsulateBits", isHybrid);
      const sender = await createEncapsulator(pk, opts);
      const recipient = await createDecapsulator(sk, opts);
      for (let i = 0; i < 5; i++) {
        // what the runtime encapsulates
        const [ct, ss] = await sender.encap();
        assertEquals(await referenceDecap(s, sk, ct), ss);
        assertEquals(await recipient.decap(ct), ss);
        // and what the components do
        const [ct2, ss2] = await referenceEncap(s, pk);
        assertEquals(await recipient.decap(ct2), ss2);
        // the implicit rejection of ML-KEM
        ct2[0] ^= 1;
        assertEquals(
          await recipient.decap(ct2),
          await referenceDecap(s, sk, ct2),
        );
      }
      assertEquals(encap.calls, 5);
      assertEquals(decap.calls, 15);
      recipient.destroy();
    });

    describe("key generation", () => {
      /**
       * The methods which a runtime with the hybrid KEM has, without which
       * key generation is not delegated: Node.js 20 and 22 have none.
       */
      function fakeKem() {
        stub("encapsulateBits", isHybrid, notSupported);
        stub("decapsulateBits", isHybrid, notSupported);
      }

      /** A key pair which the runtime "generates": one of the reference. */
      async function fakeGenerated() {
        fakeKem();
        const seed = random(32);
        const [pk] = await deriveHybridKemKeyPair(
          seed,
          s.derivePq,
          s.deriveT,
          s.js,
        );
        const pair = {
          publicKey: { algorithm: { name: s.name }, type: "public" },
          privateKey: { algorithm: { name: s.name }, type: "private" },
        };
        const generateKey = stub(
          "generateKey",
          isHybrid,
          () => Promise.resolve(pair),
        );
        const exportKey = stub("exportKey", isHybrid, (args) => {
          const [format, key] = args as [string, unknown];
          return Promise.resolve(
            bufferOf(
              format === "raw-public" && key === pair.publicKey
                ? pk
                : format === "raw-seed" && key === pair.privateKey
                ? seed
                : new Uint8Array(0),
            ),
          );
        });
        return { pk, seed, generateKey, exportKey };
      }

      it("should generate the key pair in the runtime unless useWebCrypto is false", async () => {
        for (const option of OPTIONS) {
          const generated = await fakeGenerated();
          const [pk, sk] = await generateHybridKemKeyPair(
            s.derivePq,
            s.deriveT,
            optsOf(option),
          );
          assertEquals(pk.length, pkSize);
          assertEquals(sk.length, 32);
          const expected = delegates(option);
          assertEquals(
            generated.generateKey.calls,
            expected ? 1 : 0,
            `${option}`,
          );
          if (expected) {
            assertEquals([pk, sk], [generated.pk, generated.seed]);
            assertEquals(generated.exportKey.calls, 2);
          } else {
            assertNotEquals(sk, generated.seed);
          }
          // a key pair either way
          const [ct, ss] = await referenceEncap(s, pk);
          assertEquals(await referenceDecap(s, sk, ct), ss);
          restore();
        }
      });

      it("should ask the runtime for an extractable key pair which decapsulates", async () => {
        const seen: unknown[][] = [];
        fakeKem();
        stub("generateKey", isHybrid, (args) => {
          seen.push(args);
          return notSupported();
        });
        await generateHybridKemKeyPair(s.derivePq, s.deriveT, {
          useWebCrypto: true,
        });
        assertEquals(seen, [[{ name: s.name }, true, ["decapsulateBits"]]]);
      });

      it("should not call the functions of the components if the runtime generates the key pair", async () => {
        const generated = await fakeGenerated();
        let calls = 0;
        const derivePq: DeriveKemKeyPair = (seed, opts) => {
          calls++;
          return s.derivePq(seed, opts);
        };
        const [, sk] = await generateHybridKemKeyPair(derivePq, s.deriveT, {
          useWebCrypto: true,
        });
        assertEquals(sk, generated.seed);
        assertEquals(calls, 0);
        // but it has to be a function, and the traditional one a component
        await assertRejects(
          () =>
            generateHybridKemKeyPair(
              undefined as unknown as DeriveKemKeyPair,
              s.deriveT,
              { useWebCrypto: true },
            ),
          HybridKemError,
          "the function of the post-quantum component must be a function",
        );
        await assertRejects(
          () =>
            generateHybridKemKeyPair(
              s.derivePq,
              s.derivePq as unknown as typeof s.deriveT,
              { useWebCrypto: true },
            ),
          HybridKemError,
          "the function of the traditional component must be one of a hybrid KEM",
        );
        await assertRejects(
          () =>
            generateHybridKemKeyPair(
              s.derivePq,
              { hybrid: s.deriveT.hybrid } as unknown as typeof s.deriveT,
              { useWebCrypto: true },
            ),
          HybridKemError,
          "the function of the traditional component must be a function",
        );
        assertEquals(generated.generateKey.calls, 1);
      });

      it("should fall back if the runtime fails to generate or export the key pair", async () => {
        const fakes: (() => void)[] = [
          // as the runtimes which do not implement the hybrid KEM
          () => stub("generateKey", isHybrid, notSupported),
          () => stub("generateKey", isHybrid, () => Promise.resolve(undefined)),
          () => stub("exportKey", isHybrid, () => Promise.reject(new Error())),
          // keys which are not of the sizes of the hybrid KEM
          () =>
            stub(
              "exportKey",
              isHybrid,
              (args) =>
                Promise.resolve(
                  new ArrayBuffer(args[0] === "raw-seed" ? 31 : pkSize),
                ),
            ),
          () =>
            stub(
              "exportKey",
              isHybrid,
              (args) =>
                Promise.resolve(
                  new ArrayBuffer(args[0] === "raw-seed" ? 32 : pkSize + 1),
                ),
            ),
        ];
        for (const [i, fake] of fakes.entries()) {
          const generated = await fakeGenerated();
          fake();
          const [pk, sk] = await generateHybridKemKeyPair(
            s.derivePq,
            s.deriveT,
            { ...s.js, useWebCrypto: true },
          );
          assertNotEquals(sk, generated.seed, `${i}`);
          const [ct, ss] = await referenceEncap(s, pk);
          assertEquals(await referenceDecap(s, sk, ct), ss, `${i}`);
          restore();
        }
      });

      it("should fall back if the runtime has no encapsulateBits()", async () => {
        const generated = await fakeGenerated();
        remove("encapsulateBits");
        const [, sk] = await generateHybridKemKeyPair(s.derivePq, s.deriveT, {
          ...s.js,
          useWebCrypto: true,
        });
        assertNotEquals(sk, generated.seed);
        assertEquals(generated.generateKey.calls, 0);
      });
    });
  });
});
