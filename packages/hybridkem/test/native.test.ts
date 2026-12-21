import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import {
  type CreateKemDecapsulator,
  type DeriveKemKeyPair,
  hybridKemDecap,
  type HybridKemDecapFallback,
  type HybridKemDecapsulatorOptions,
  HybridKemError,
  hybridKemKeyGen,
  type HybridKemKeyGenOptions,
} from "../mod.ts";
import { nativeByDefault } from "../src/native.ts";
import { notSupported, original, remove, restore, stub } from "./subtle.ts";
import {
  BOTH,
  decapsulatorOptionsOf,
  FORCED,
  functionsOf,
  type Mode,
  NATIVE,
  PQ_ENCAP_SEED_SIZE,
  pqOptionsOf,
  referenceDecap,
  referenceEncap,
  type Suite,
  SUITES,
  tOptionsOf,
} from "./utils.ts";

// What each hybrid KEM tells of itself, by its name.
const PARAMS = Object.fromEntries(
  SUITES.map((s) => [s.name, s.deriveT.hybrid]),
);
const NAMES = Object.keys(PARAMS);
const random = (size: number) => crypto.getRandomValues(new Uint8Array(size));

const UNAVAILABLE =
  "of the Web Cryptography API is not available: pass the option fallback";
const DESTROYED = "the decapsulator has been destroyed";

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
  const algorithm = { name: s.name };
  // by the components alone, whatever the runtime is made to have
  const publicKeyOf = async (seed: Uint8Array) =>
    (await functionsOf(s).derive(seed, FORCED))[0];
  const keys: FakeKey[] = [];
  const generated: FakeKey[] = [];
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
  const generateKey = stub("generateKey", isHybrid, async (args) => {
    const seed = random(32);
    const privateKey: FakeKey = {
      format: "raw-seed",
      data: seed,
      algorithm,
      extractable: args[1],
      usages: args[2],
    };
    generated.push(privateKey);
    return {
      publicKey: {
        format: "raw-public",
        data: await publicKeyOf(seed),
        algorithm,
        extractable: true,
        usages: [],
      },
      privateKey,
    };
  });
  const exportKey = stub("exportKey", isHybrid, (args) => {
    const [format, key] = args as [string, FakeKey];
    return key.format === format && key.extractable === true
      ? Promise.resolve(bufferOf(key.data))
      : Promise.reject(new DOMException("no", "InvalidAccessError"));
  });
  const getPublicKey = stub("getPublicKey", isHybrid, async (args) => {
    const [key, usages] = args as [FakeKey, unknown];
    if (key.format !== "raw-seed") {
      throw new DOMException("no", "InvalidAccessError");
    }
    return {
      format: "raw-public",
      data: await publicKeyOf(key.data),
      algorithm,
      extractable: true,
      usages,
    };
  });
  return {
    keys,
    generated,
    importKey,
    encapsulateBits,
    decapsulateBits,
    generateKey,
    exportKey,
    getPublicKey,
  };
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
      (await functionsOf(s).generate(FORCED))[0],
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
  const MODES: [string, Mode][] = [
    ["without a fallback", NATIVE],
    ["with a fallback", BOTH],
    ["with forceFallback", FORCED],
  ];
  /**
   * Whether the hybrid KEM of the runtime is tried in a mode, where the
   * runtime has the operations of a KEM: with a fallback, it is not where
   * Node.js prints a warning.
   */
  const tried = (mode: Mode) =>
    mode.fallback === false ||
    (mode.force !== true && nativeByDefault(s.deriveT.hybrid));

  const { derive, generate, createEncapsulator, createDecapsulator } =
    functionsOf(s);
  /** A key pair of the components, whatever the runtime is made to have. */
  const keyPair = () => generate(FORCED);

  /** The function of ML-KEM, which tells how many times it is called. */
  function countingPq() {
    const c = {
      calls: 0,
      /** The options of a decapsulator in a mode, with the function. */
      options: (mode: Mode): HybridKemDecapsulatorOptions | undefined => {
        if (mode.fallback === false) return undefined;
        const create: CreateKemDecapsulator = (sk) => {
          c.calls++;
          return s.pq.createDecapsulator(sk, pqOptionsOf(s.pq.decap));
        };
        return {
          fallback: hybridKemDecap(create, s.createTDecapsulator, {
            t: tOptionsOf(s),
          }),
          forceFallback: mode.force,
        };
      },
    };
    return c;
  }

  describe(`${s.name} and the Web Cryptography API`, () => {
    afterEach(restore);

    it("should use the hybrid KEM of the runtime unless forceFallback is true", async () => {
      const [pk, sk] = await keyPair();
      for (const [what, mode] of MODES) {
        const native = fakeNative(s);
        const pq = countingPq();
        const sender = await createEncapsulator(pk, mode);
        const recipient = await s.raw.createDecapsulator(sk, pq.options(mode));
        assertEquals(sender.alg, s.name);
        assertEquals(recipient.alg, s.name);
        const [ct, ss] = await sender.encap();
        assertEquals(ct.length, ctSize);
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(await referenceDecap(s, sk, ct), ss);

        const expected = tried(mode);
        assertEquals(native.importKey.calls, expected ? 2 : 0, what);
        assertEquals(native.encapsulateBits.calls, expected ? 1 : 0, what);
        assertEquals(native.decapsulateBits.calls, expected ? 2 : 0, what);
        // The components of the private key are not created if not needed,
        // and there are none without a fallback.
        assertEquals(pq.calls, expected ? 0 : 1, what);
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

    it("should encapsulate with a seed by the fallback", async () => {
      const [pk, sk] = await keyPair();
      const seed = random(PQ_ENCAP_SEED_SIZE + s.tSeedSize);
      const native = fakeNative(s);
      if (tried(BOTH)) {
        const sender = await createEncapsulator(pk, BOTH);
        const [ct, ss] = await sender.encap({ seed });
        assertEquals(native.encapsulateBits.calls, 0);
        assertEquals([ct, ss], await sender.encap({ seed }));
        assertEquals(await referenceDecap(s, sk, ct), ss);
        // reuse the buffer right after the call
        const buf = seed.slice();
        const encapsulating = sender.encap({ seed: buf });
        buf.fill(0);
        assertEquals(await encapsulating, [ct, ss]);
        // and the next one without a seed is delegated
        await sender.encap();
        assertEquals(native.encapsulateBits.calls, 1);
      }
      // The Web Cryptography API cannot be given one.
      const sender = await createEncapsulator(pk, NATIVE);
      const calls = native.encapsulateBits.calls;
      for (const bad of [seed, seed.subarray(1), "seed" as never]) {
        await assertRejects(
          () => sender.encap({ seed: bad }),
          HybridKemError,
          "the Web Cryptography API cannot encapsulate with a seed: pass the option fallback",
        );
      }
      assertEquals(native.encapsulateBits.calls, calls);
      // one which the options inherit is none
      const [ct, ss] = await sender.encap(Object.create({ seed }));
      assertEquals(await referenceDecap(s, sk, ct), ss);
      assertEquals(native.encapsulateBits.calls, calls + 1);
    });

    it("should check the parts of a public key by the components of a fallback", async () => {
      const [pk] = await keyPair();
      const native = fakeNative(s);
      // ML-KEM: a coefficient which is not reduced
      const bad = pk.slice();
      bad[0] = 0xff;
      bad[1] |= 0x0f;
      await assertRejects(() => createEncapsulator(bad, BOTH), HybridKemError);
      for (const mode of [BOTH, NATIVE]) {
        await assertRejects(
          () => createEncapsulator(pk.subarray(1), mode),
          HybridKemError,
          `pk must be ${pkSize} octets in length`,
        );
      }
      assertEquals(native.importKey.calls, 0);
      // Without a fallback, the runtime checks the key as it does.
      await createEncapsulator(bad, NATIVE);
      assertEquals(native.importKey.calls, 1);
    });

    it("should use the arguments as they are when called", async () => {
      const [pk, sk] = await keyPair();
      const [ct, ss] = await (await createEncapsulator(pk, FORCED)).encap();
      for (const [what, mode] of MODES) {
        // also for the fallback of a ciphertext which the runtime fails
        for (const failing of [false, true]) {
          if (failing && (mode.fallback === false || !tried(mode))) continue;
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
          const keys = [pk.slice(), sk.slice(), sk.slice()];
          const creating = [
            createEncapsulator(keys[0], mode),
            createDecapsulator(keys[1], mode),
          ] as const;
          const deriving = derive(keys[2], mode);
          keys.forEach((key) => key.fill(0));
          const [sender, recipient] = await Promise.all(creating);
          assertEquals(await deriving, [pk, sk], what);
          const [ct2, ss2] = await sender.encap();
          assertEquals(await referenceDecap(s, sk, ct2), ss2, what);

          const buf = ct.slice();
          const decapsulating = recipient.decap(buf);
          buf.fill(0);
          assertEquals(await decapsulating, ss, what);
          if (tried(mode)) {
            assertEquals(native.decapsulateBits.calls, failing ? 0 : 1);
          }
          recipient.destroy();
          restore();
        }
      }
    });

    it("should not touch the hybrid KEM of the runtime if it is not to be used", async () => {
      const [pk, sk] = await keyPair();
      for (const [what, mode] of MODES) {
        if (tried(mode)) continue;
        const native = fakeNative(s);
        await createEncapsulator(pk, mode);
        (await createDecapsulator(sk, mode)).destroy();
        await generate(mode);
        await derive(sk, mode);
        assertEquals(native.importKey.calls, 0, what);
        assertEquals(native.generateKey.calls, 0, what);
        assertEquals(native.getPublicKey.calls, 0, what);
        restore();
      }
    });

    it("should fall back if the runtime does not implement the hybrid KEM", async () => {
      if (!tried(BOTH)) return;
      const [pk, sk] = await keyPair();
      // as the runtimes other than Node.js
      const importKey = stub("importKey", isHybrid, notSupported);
      const generateKey = stub("generateKey", isHybrid, notSupported);
      const encap = stub("encapsulateBits", isHybrid);
      const decap = stub("decapsulateBits", isHybrid);
      const pq = countingPq();
      const sender = await createEncapsulator(pk, BOTH);
      // The components of the private key are created at once.
      const recipient = await s.raw.createDecapsulator(sk, pq.options(BOTH));
      assertEquals(pq.calls, 1);
      const [ct, ss] = await sender.encap();
      assertEquals(await recipient.decap(ct), ss);
      assertEquals(await referenceDecap(s, sk, ct), ss);
      assertEquals(importKey.calls, 2);
      assertEquals(encap.calls, 0);
      assertEquals(decap.calls, 0);
      assertEquals(pq.calls, 1);
      recipient.destroy();
      // and so are the key pairs
      const [pk2, sk2] = await generate(BOTH);
      assertEquals(generateKey.calls, 1);
      assertEquals(await derive(sk2, BOTH), [pk2, sk2]);
      assertEquals(importKey.calls, 3);
    });

    it("should reject without a fallback if the runtime does not implement the hybrid KEM", async () => {
      const [pk, sk] = await keyPair();
      const message = `${s.name} ${UNAVAILABLE}`;
      const rejects = async () => {
        await assertRejects(() => generate(NATIVE), HybridKemError, message);
        await assertRejects(() => derive(sk, NATIVE), HybridKemError, message);
        await assertRejects(
          () => createEncapsulator(pk, NATIVE),
          HybridKemError,
          message,
        );
        await assertRejects(
          () => createDecapsulator(sk, NATIVE),
          HybridKemError,
          message,
        );
      };
      // as the runtimes other than Node.js: they have the operations of a
      // KEM and getPublicKey(), which not every Node.js has, and not the
      // hybrid KEM
      const importKey = stub("importKey", isHybrid, notSupported);
      const generateKey = stub("generateKey", isHybrid, notSupported);
      const encap = stub("encapsulateBits", isHybrid);
      const decap = stub("decapsulateBits", isHybrid);
      const getPublicKey = stub("getPublicKey", isHybrid);
      await rejects();
      assertEquals(importKey.calls, 3);
      assertEquals(generateKey.calls, 1);
      assertEquals(encap.calls, 0);
      assertEquals(decap.calls, 0);
      assertEquals(getPublicKey.calls, 0);
      // as Firefox and WebKit, which have the Web Cryptography API
      for (const missing of ["encapsulateBits", "decapsulateBits"] as const) {
        restore();
        const native = fakeNative(s);
        remove(missing);
        await rejects();
        assertEquals(native.importKey.calls, 0, missing);
        assertEquals(native.generateKey.calls, 0, missing);
      }
    });

    it("should fall back if the runtime has no encapsulateBits()", async () => {
      const [pk, sk] = await keyPair();
      for (const missing of ["encapsulateBits", "decapsulateBits"] as const) {
        const native = fakeNative(s);
        remove(missing);
        const sender = await createEncapsulator(pk, BOTH);
        const recipient = await createDecapsulator(sk, BOTH);
        const [ct, ss] = await sender.encap();
        assertEquals(await recipient.decap(ct), ss);
        const [pk2, sk2] = await generate(BOTH);
        assertEquals(await derive(sk2, BOTH), [pk2, sk2]);
        assertEquals(native.importKey.calls, 0, missing);
        assertEquals(native.generateKey.calls, 0, missing);
        recipient.destroy();
        restore();
      }
    });

    it("should fall back for good if the runtime fails to encapsulate", async () => {
      if (!tried(BOTH)) return;
      const [pk, sk] = await keyPair();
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
        const sender = await createEncapsulator(pk, BOTH);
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

    it("should reject without a fallback if the runtime fails to encapsulate", async () => {
      const [pk, sk] = await keyPair();
      const native = fakeNative(s);
      let failing = true;
      const encap = stub(
        "encapsulateBits",
        isHybrid,
        async () => {
          if (failing) throw new Error("failure");
          const [ct, ss] = await referenceEncap(s, pk);
          return { ciphertext: bufferOf(ct), sharedKey: bufferOf(ss) };
        },
      );
      const sender = await createEncapsulator(pk, NATIVE);
      for (let i = 0; i < 2; i++) {
        await assertRejects(
          () => sender.encap(),
          HybridKemError,
          "the Web Cryptography API failed to encapsulate",
        );
      }
      // It is asked again, as there is nothing else.
      assertEquals(encap.calls, 2);
      failing = false;
      const [ct, ss] = await sender.encap();
      assertEquals(await referenceDecap(s, sk, ct), ss);
      assertEquals(encap.calls, 3);
      assertEquals(native.encapsulateBits.calls, 0);
    });

    it("should fall back for the ciphertext which the runtime fails to decapsulate", async () => {
      if (!tried(BOTH)) return;
      const [pk, sk] = await keyPair();
      const [ct, ss] = await (await createEncapsulator(pk, FORCED)).encap();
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
        const recipient = await s.raw.createDecapsulator(sk, pq.options(BOTH));
        assertEquals(pq.calls, 0);
        // The components are created for it, once.
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(
          await Promise.all([recipient.decap(ct), recipient.decap(ct)]),
          [ss, ss],
        );
        assertEquals(decap.calls, 3);
        assertEquals(pq.calls, 1);
        // Whoever sends such a ciphertext does not turn it off for the rest.
        failing = false;
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(decap.calls, 4);
        assertEquals(pq.calls, 1);
        assertEquals(native.decapsulateBits.calls, 0);
        recipient.destroy();
        restore();
      }
    });

    it("should reject without a fallback what the runtime fails to decapsulate", async () => {
      const [pk, sk] = await keyPair();
      const [ct, ss] = await (await createEncapsulator(pk, FORCED)).encap();
      const native = fakeNative(s);
      let failing = true;
      const decap = stub(
        "decapsulateBits",
        isHybrid,
        (args) =>
          failing
            ? Promise.reject(new Error("failure"))
            : referenceDecap(s, sk, args[2] as Uint8Array).then(bufferOf),
      );
      const recipient = await createDecapsulator(sk, NATIVE);
      for (let i = 0; i < 2; i++) {
        await assertRejects(
          () => recipient.decap(ct),
          HybridKemError,
          "the Web Cryptography API failed to decapsulate",
        );
      }
      // The key stays in the runtime, which is asked again.
      failing = false;
      assertEquals(await recipient.decap(ct), ss);
      assertEquals(decap.calls, 3);
      assertEquals(native.decapsulateBits.calls, 0);
      recipient.destroy();
    });

    it("should reject as the components do what the runtime fails to decapsulate", async () => {
      if (!tried(BOTH)) return;
      const [pk, sk] = await keyPair();
      const [ct] = await (await createEncapsulator(pk, FORCED)).encap();
      fakeNative(s);
      stub(
        "decapsulateBits",
        isHybrid,
        () => Promise.reject(new DOMException("no", "OperationError")),
      );
      const recipient = await createDecapsulator(sk, BOTH);
      await assertRejects(
        () => recipient.decap(ct.subarray(1)),
        HybridKemError,
        `ct must be ${ctSize} octets in length`,
      );
      if (!s.tFallback) {
        // a point which is not on the curve
        const bad = ct.slice();
        bad[bad.length - 1] ^= 1;
        await assertRejects(() => recipient.decap(bad), HybridKemError);
      }
      recipient.destroy();
    });

    it("should not use the key of the runtime after destroy", async () => {
      const [pk, sk] = await keyPair();
      const [ct, ss] = await (await createEncapsulator(pk, FORCED)).encap();
      for (const mode of [NATIVE, BOTH]) {
        if (!tried(mode)) continue;
        const native = fakeNative(s);
        const pq = countingPq();
        const recipient = await s.raw.createDecapsulator(sk, pq.options(mode));
        assertEquals(await recipient.decap(ct), ss);
        const decapsulating = recipient.decap(ct);
        recipient.destroy();
        recipient.destroy();
        // What the runtime had begun is not returned either.
        await assertRejects(() => decapsulating, HybridKemError, DESTROYED);
        await assertRejects(
          () => recipient.decap(ct),
          HybridKemError,
          DESTROYED,
        );
        assertEquals(native.decapsulateBits.calls, 2);
        assertEquals(pq.calls, 0);
        assertEquals(recipient.alg, s.name);
        restore();
      }
    });

    it("should not create the components after destroy", async () => {
      if (!tried(BOTH)) return;
      const [pk, sk] = await keyPair();
      const [ct] = await (await createEncapsulator(pk, FORCED)).encap();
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
      const recipient = await s.raw.createDecapsulator(sk, pq.options(BOTH));
      // destroyed while the runtime is failing: there is no fallback
      const decapsulating = recipient.decap(ct);
      recipient.destroy();
      await assertRejects(() => decapsulating, HybridKemError, DESTROYED);
      assertEquals(pq.calls, 0);
    });

    it("should erase the key of the fallback before destroy() returns", async () => {
      if (!tried(BOTH)) return;
      const [pk, sk] = await keyPair();
      const [ct, ss] = await (await createEncapsulator(pk, FORCED)).encap();
      fakeNative(s);
      stub("decapsulateBits", isHybrid, () => Promise.reject(new Error("no")));
      // a fallback which counts destroy(), and which is created when the
      // gate opens
      const real = decapsulatorOptionsOf(s)?.fallback as HybridKemDecapFallback;
      let destroyed = 0;
      let gate: Promise<void> = Promise.resolve();
      let entered = () => {};
      let given: Uint8Array = new Uint8Array(0);
      const fallback: HybridKemDecapFallback = {
        alg: real.alg,
        _decapsulator: async (key) => {
          given = key;
          const soft = await real._decapsulator(key);
          entered();
          await gate;
          return {
            alg: soft.alg,
            decap: (c) => soft.decap(c),
            destroy: () => {
              destroyed++;
              soft.destroy();
            },
          };
        },
      };

      // The fallback has decapsulated, and holds the key now.
      const recipient = await s.raw.createDecapsulator(sk, { fallback });
      assertEquals(await recipient.decap(ct), ss);
      assertEquals(destroyed, 0);
      // The seed which it was created from is erased.
      assertEquals(given, new Uint8Array(32));
      recipient.destroy();
      // not in a later microtask
      assertEquals(destroyed, 1);
      recipient.destroy();
      assertEquals(destroyed, 1);

      // The fallback is being created: it is destroyed once it is.
      destroyed = 0;
      let open = () => {};
      gate = new Promise((resolve) => open = resolve);
      const creating = new Promise<void>((resolve) => entered = resolve);
      const pending = await s.raw.createDecapsulator(sk, { fallback });
      const falling = pending.decap(ct);
      await creating;
      // The seed is erased once the fallback has read it, and not when its
      // decapsulator is created: destroy() could not reach it meanwhile.
      assertEquals(given.length, 32);
      assertEquals(given, new Uint8Array(32));
      pending.destroy();
      assertEquals(given, new Uint8Array(32));
      assertEquals(destroyed, 0);
      open();
      await assertRejects(() => falling, HybridKemError, DESTROYED);
      assertEquals(destroyed, 1);
      pending.destroy();
      assertEquals(destroyed, 1);
    });

    it("should interoperate with the hybrid KEM of the runtime, if it has one", async () => {
      if (!(await hasNative(s))) return;
      const encap = stub("encapsulateBits", isHybrid);
      const decap = stub("decapsulateBits", isHybrid);
      const generateKey = stub("generateKey", isHybrid);
      // a key pair of the runtime, and one of the components
      const pairs = [await generate(NATIVE), await keyPair()];
      assertEquals(generateKey.calls, 1);
      for (const [pk, sk] of pairs) {
        assertEquals(pk.length, pkSize);
        assertEquals(sk.length, 32);
        // the public key of the seed, by the runtime and by the components
        assertEquals(await derive(sk, NATIVE), [pk, sk]);
        assertEquals(await derive(sk, FORCED), [pk, sk]);
        const sender = await createEncapsulator(pk, NATIVE);
        const recipient = await createDecapsulator(sk, NATIVE);
        for (let i = 0; i < 3; i++) {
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
        recipient.destroy();
      }
      assertEquals(encap.calls, 6);
      assertEquals(decap.calls, 18);
    });

    describe("key generation", () => {
      /** The function of ML-KEM, which tells how many times it is called. */
      function countingKeyGen() {
        const c = {
          calls: 0,
          options: (mode: Mode): HybridKemKeyGenOptions | undefined => {
            if (mode.fallback === false) return undefined;
            const derivePq: DeriveKemKeyPair = (seed) => {
              c.calls++;
              return s.pq.derive(seed, pqOptionsOf(s.pq.keyGen));
            };
            return {
              fallback: hybridKemKeyGen(derivePq, s.deriveT, {
                t: tOptionsOf(s),
              }),
              forceFallback: mode.force,
            };
          },
        };
        return c;
      }

      it("should generate the key pair in the runtime unless forceFallback is true", async () => {
        for (const [what, mode] of MODES) {
          const native = fakeNative(s);
          const keyGen = countingKeyGen();
          const [pk, sk] = await s.raw.generate(keyGen.options(mode));
          assertEquals(pk.length, pkSize);
          assertEquals(sk.length, 32);
          const expected = tried(mode);
          assertEquals(native.generateKey.calls, expected ? 1 : 0, what);
          assertEquals(native.exportKey.calls, expected ? 2 : 0, what);
          // The functions of the components are not called then.
          assertEquals(keyGen.calls, expected ? 0 : 1, what);
          if (expected) {
            // an extractable key pair which decapsulates
            assertEquals(native.generated.length, 1);
            assertEquals(native.generated[0].data, sk);
            assertEquals(native.generated[0].extractable, true);
            assertEquals(native.generated[0].usages, ["decapsulateBits"]);
          }
          // a key pair either way
          const [ct, ss] = await referenceEncap(s, pk);
          assertEquals(await referenceDecap(s, sk, ct), ss, what);
          restore();
        }
      });

      it("should derive the public key in the runtime unless forceFallback is true", async () => {
        const [pk, sk] = await keyPair();
        for (const [what, mode] of MODES) {
          const native = fakeNative(s);
          const keyGen = countingKeyGen();
          const given = sk.slice();
          const deriving = s.raw.derive(given, keyGen.options(mode));
          // reuse the buffer right after the call
          given.fill(0);
          const pair = await deriving;
          assertEquals(pair, [pk, sk], what);
          // The private key is a copy of the seed.
          pair[1].fill(0);
          assertNotEquals(sk, pair[1]);

          const expected = tried(mode);
          assertEquals(native.importKey.calls, expected ? 1 : 0, what);
          assertEquals(native.getPublicKey.calls, expected ? 1 : 0, what);
          assertEquals(native.exportKey.calls, expected ? 1 : 0, what);
          assertEquals(keyGen.calls, expected ? 0 : 1, what);
          if (expected) {
            // the seed, which is not to be extracted
            assertEquals(native.keys, [{
              format: "raw-seed",
              data: sk,
              algorithm: { name: s.name },
              extractable: false,
              usages: ["decapsulateBits"],
            }]);
          }
          restore();
        }
      });

      // What the runtime may do instead of giving a key pair, and whether
      // it breaks the generation of one and the derivation of a public key.
      const failures: [boolean, boolean, () => void][] = [
        // as the runtimes which do not implement the hybrid KEM
        [true, false, () => stub("generateKey", isHybrid, notSupported)],
        [
          true,
          false,
          () => stub("generateKey", isHybrid, () => Promise.resolve(undefined)),
        ],
        [false, true, () => stub("importKey", isHybrid, notSupported)],
        [false, true, () => remove("getPublicKey")],
        [
          false,
          true,
          () =>
            stub("getPublicKey", isHybrid, () => Promise.reject(new Error())),
        ],
        [
          true,
          true,
          () => stub("exportKey", isHybrid, () => Promise.reject(new Error())),
        ],
        // keys which are not of the sizes of the hybrid KEM
        [
          true,
          true,
          () =>
            stub(
              "exportKey",
              isHybrid,
              (args) =>
                Promise.resolve(
                  new ArrayBuffer(args[0] === "raw-seed" ? 31 : pkSize - 1),
                ),
            ),
        ],
        [
          true,
          true,
          () =>
            stub(
              "exportKey",
              isHybrid,
              (args) =>
                Promise.resolve(
                  new ArrayBuffer(args[0] === "raw-seed" ? 32 : pkSize + 1),
                ),
            ),
        ],
        [
          true,
          false,
          () =>
            stub(
              "exportKey",
              isHybrid,
              (args) =>
                Promise.resolve(
                  args[0] === "raw-seed"
                    ? new ArrayBuffer(33)
                    : bufferOf((args[1] as FakeKey).data),
                ),
            ),
        ],
      ];

      it("should fall back if the runtime fails to generate, derive or export", async () => {
        if (!tried(BOTH)) return;
        const [pk0, sk0] = await keyPair();
        for (const [i, [noGenerate, noDerive, fail]] of failures.entries()) {
          const native = fakeNative(s);
          fail();
          const keyGen = countingKeyGen();
          const [pk, sk] = await s.raw.generate(keyGen.options(BOTH));
          assertEquals(
            keyGen.calls,
            noGenerate ? 1 : 0,
            `${i}`,
          );
          // What the runtime generated is not what is returned then.
          if (noGenerate) {
            for (const key of native.generated) {
              assertNotEquals(sk, key.data, `${i}`);
            }
          }
          const [ct, ss] = await referenceEncap(s, pk);
          assertEquals(await referenceDecap(s, sk, ct), ss, `${i}`);

          keyGen.calls = 0;
          assertEquals(
            await s.raw.derive(sk0, keyGen.options(BOTH)),
            [pk0, sk0],
            `${i}`,
          );
          assertEquals(keyGen.calls, noDerive ? 1 : 0, `${i}`);
          restore();
        }
      });

      it("should reject without a fallback if the runtime fails to generate, derive or export", async () => {
        const [pk0, sk0] = await keyPair();
        const message = `${s.name} ${UNAVAILABLE}`;
        for (const [i, [noGenerate, noDerive, fail]] of failures.entries()) {
          fakeNative(s);
          fail();
          if (noGenerate) {
            await assertRejects(
              () => generate(NATIVE),
              HybridKemError,
              message,
              `${i}`,
            );
          } else {
            assertEquals((await generate(NATIVE))[0].length, pkSize, `${i}`);
          }
          if (noDerive) {
            await assertRejects(
              () => derive(sk0, NATIVE),
              HybridKemError,
              message,
              `${i}`,
            );
          } else {
            assertEquals(await derive(sk0, NATIVE), [pk0, sk0], `${i}`);
          }
          restore();
        }
      });

      it("should reject a seed which is not one before the runtime is asked", async () => {
        const native = fakeNative(s);
        for (const mode of [NATIVE, BOTH]) {
          for (const bad of [random(31), random(33), "seed" as never]) {
            await assertRejects(() => derive(bad, mode), HybridKemError);
          }
        }
        assertEquals(native.importKey.calls, 0);
      });
    });
  });
});
