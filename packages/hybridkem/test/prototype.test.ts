import {
  assertEquals,
  assertNotEquals,
  assertRejects,
  assertThrows,
} from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  createX25519Encapsulator,
  generateMlKem768X25519KeyPair,
  hybridKemEncap,
  HybridKemError,
  hybridKemKeyGen,
  type KemEncapOptions,
  type X25519Options,
} from "../mod.ts";
import {
  decapsulatorOptionsOf,
  encapsulatorOptionsOf,
  FORCED,
  functionsOf,
  JS,
  keyGenOptionsOf,
  PQ_ENCAP_SEED_SIZE,
  pqOptionsOf,
  SUITES,
  tOptionsOf,
} from "./utils.ts";

// What something else has put in Object.prototype, e.g. with a merge of
// untrusted data which is vulnerable to prototype pollution, is not an
// option of a call.

/** Runs `fn` with members added to a prototype, and removes them. */
async function polluted<T>(
  members: Record<string, unknown>,
  fn: () => Promise<T>,
  // deno-lint-ignore no-explicit-any
  proto: any = Object.prototype,
): Promise<T> {
  for (const [name, value] of Object.entries(members)) {
    proto[name] = value;
  }
  try {
    return await fn();
  } finally {
    for (const name of Object.keys(members)) {
      delete proto[name];
    }
  }
}

describe("prototype pollution", () => {
  for (const s of SUITES) {
    describe(s.name, () => {
      const seedSize = PQ_ENCAP_SEED_SIZE + s.tSeedSize;
      const { generate, createEncapsulator } = functionsOf(s);

      it("ignores a seed which the options of encap inherit", async () => {
        const [pk] = await generate();
        const sender = await createEncapsulator(pk);
        const seed = new Uint8Array(seedSize).fill(7);
        const known = await sender.encap({ seed });
        assertEquals(await sender.encap({ seed }), known);

        // from Object.prototype
        const [viaObject, viaNone] = await polluted(
          { seed },
          async () => [await sender.encap({}), await sender.encap()],
        );
        assertNotEquals(viaObject[1], known[1]);
        assertNotEquals(viaNone[1], known[1]);

        // from a prototype of the options
        const inherited = Object.create({ seed }) as KemEncapOptions;
        assertEquals(inherited.seed, seed);
        assertNotEquals((await sender.encap(inherited))[1], known[1]);
      });

      it("uses a seed which the options of encap have themselves", async () => {
        const [pk] = await generate();
        const sender = await createEncapsulator(pk);
        const seed = new Uint8Array(seedSize).fill(7);
        const known = await sender.encap({ seed });

        // also while Object.prototype has another one
        const other = new Uint8Array(seedSize).fill(9);
        assertEquals(
          await polluted({ seed: other }, () => sender.encap({ seed })),
          known,
        );
        // a getter of the options themselves, which is read once
        let reads = 0;
        const opts = {
          get seed(): Uint8Array {
            reads++;
            return seed;
          },
        };
        assertEquals(await sender.encap(opts), known);
        assertEquals(reads, 1);
        // and options without a prototype
        const bare = Object.assign(Object.create(null), { seed });
        assertEquals(await sender.encap(bare), known);
      });

      it("ignores a seed which the options of the traditional component inherit", async () => {
        const t = tOptionsOf(s);
        const [pkT] = await s.deriveT(new Uint8Array(s.tSeedSize).fill(1), t);
        const sender = await s.createTEncapsulator(pkT, t);
        const seed = new Uint8Array(s.tSeedSize).fill(7);
        const known = await sender.encap({ seed });
        assertEquals(await sender.encap({ seed }), known);

        const viaObject = await polluted({ seed }, () => sender.encap({}));
        assertNotEquals(viaObject[1], known[1]);
        const inherited = Object.create({ seed }) as KemEncapOptions;
        assertNotEquals((await sender.encap(inherited))[1], known[1]);

        // and uses one which they have themselves, read once
        let reads = 0;
        const opts = {
          get seed(): Uint8Array {
            reads++;
            return seed;
          },
        };
        const other = new Uint8Array(s.tSeedSize).fill(9);
        assertEquals(
          await polluted({ seed: other }, () => sender.encap(opts)),
          known,
        );
        assertEquals(reads, 1);
      });

      it("ignores a fallback and a forceFallback which the options inherit", async () => {
        const [pk, sk] = await generate();
        const keyGen = keyGenOptionsOf(s, FORCED);
        const encap = encapsulatorOptionsOf(s, FORCED);
        const decap = decapsulatorOptionsOf(s, FORCED);
        // Invalid ones, which would be rejected if they were taken for
        // options.
        await assertRejects(
          () => s.raw.createEncapsulator(pk, { forceFallback: "yes" as never }),
          HybridKemError,
          "forceFallback must be a boolean",
        );
        await assertRejects(
          () =>
            s.raw.createEncapsulator(pk, { ...encap, fallback: 1 as never }),
          HybridKemError,
          "fallback is not the one",
        );
        // With the options which the caller gives, the functions work.
        const run = async (
          own: <T extends object>(opts: T | undefined) => T | undefined,
        ) => {
          const sender = await s.raw.createEncapsulator(pk, own(encap));
          const recipient = await s.raw.createDecapsulator(sk, own(decap));
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
          const [pk2, sk2] = await s.raw.generate(own(keyGen));
          assertEquals(await s.raw.derive(sk2, own(keyGen)), [pk2, sk2]);
        };
        for (const members of [{ forceFallback: "yes" }, { fallback: 1 }]) {
          // from Object.prototype
          await polluted(members, () => run((opts) => opts));
          // from a prototype of the options
          await run((opts) =>
            Object.assign(Object.create(members), opts) as typeof opts
          );
        }

        // A fallback which the options inherit is none: there is none then.
        const inherited = Object.create({
          fallback: encap?.fallback,
          forceFallback: true,
        });
        // not "forceFallback needs the option fallback", nor the fallback
        const sender = await s.raw.createEncapsulator(pk, inherited).catch((
          e: unknown,
        ) => e);
        if (sender instanceof Error) {
          assertEquals(sender instanceof HybridKemError, true);
          assertEquals(
            sender.message,
            `${s.name} of the Web Cryptography API is not available: pass the option fallback`,
          );
        }
      });

      it("ignores the options of the components which a prototype has", async () => {
        const [pk] = await generate(FORCED);
        // What would make a component reject, if it were taken for its
        // options.
        const members = {
          pq: { forceFallback: "yes" },
          t: { forceFallback: "yes" },
        };
        const pq = pqOptionsOf(s.pq.encap);
        const t = tOptionsOf(s);
        const check = async (opts: { pq?: typeof pq; t?: X25519Options }) => {
          const sender = await s.raw.createEncapsulator(pk, {
            fallback: hybridKemEncap(
              s.pq.createEncapsulator,
              s.createTEncapsulator,
              opts,
            ),
            forceFallback: true,
          });
          assertEquals((await sender.encap())[1].length, 32);
        };
        await polluted(members, () => check({ pq, t }));
        await check(Object.assign(Object.create(members), { pq, t }));
        // and the options of a component are its own: see the tests of
        // @webpqc/mlkem and of X25519 below
      });

      it("ignores a function of a component which a prototype has", async () => {
        const hybrid = s.createTEncapsulator.hybrid;
        // A function which is not one of a traditional component.
        const notT = s.pq.createEncapsulator as never;
        for (const proto of [Function.prototype, Object.prototype]) {
          await polluted({ hybrid }, () => {
            assertThrows(
              () => hybridKemEncap(s.pq.createEncapsulator, notT),
              HybridKemError,
              "must be one of a hybrid KEM",
            );
            assertThrows(
              () => hybridKemKeyGen(s.pq.derive, s.pq.derive as never),
              HybridKemError,
              "must be one of a hybrid KEM",
            );
            return Promise.resolve();
          }, proto);
        }
      });

      it("ignores what a fallback inherits", async () => {
        const [pk] = await generate(FORCED);
        const real = encapsulatorOptionsOf(s)?.fallback;
        // An object which is a fallback only by what its prototype has.
        for (
          const fallback of [
            Object.create(real!),
            Object.create({ alg: s.name, _encapsulator: real!._encapsulator }),
          ]
        ) {
          // It is one as far as it is read: a fallback is a value which the
          // package made, and what it is given instead is the caller's.
          const sender = await s.raw.createEncapsulator(pk, {
            fallback,
            forceFallback: true,
          });
          assertEquals(sender.alg, s.name);
        }
        // But one which Object.prototype makes of any object is not, as long
        // as the option is not given.
        await polluted(
          { alg: s.name, _encapsulator: real!._encapsulator },
          async () => {
            await assertRejects(
              () => s.raw.createEncapsulator(pk, { forceFallback: true }),
              HybridKemError,
              "forceFallback needs the option fallback",
            );
          },
        );
      });
    });
  }

  describe("MLKEM768-X25519", () => {
    const s = SUITES.find((s) => s.name === "MLKEM768-X25519")!;

    it("ignores a fallback of X25519 which the options inherit", async () => {
      const [pkT, skT] = await s.deriveT(new Uint8Array(32).fill(1), JS);
      let calls = 0;
      const fallback = () => {
        calls++;
        return new Uint8Array(32);
      };
      // Forced to use a fallback, X25519 needs the option itself.
      const run = async (opts: X25519Options) => {
        await assertRejects(
          () => s.createTEncapsulator(pkT, opts),
          HybridKemError,
          "forceFallback needs the option fallback",
        );
        await assertRejects(
          () => s.createTDecapsulator(skT, opts),
          HybridKemError,
          "forceFallback needs the option fallback",
        );
      };
      // from Object.prototype
      await polluted({ fallback }, () => run({ forceFallback: true }));
      // from a prototype of the options
      await run(
        Object.assign(Object.create({ fallback }), { forceFallback: true }),
      );
      assertEquals(calls, 0);
    });

    it("ignores a forceFallback of X25519 which the options inherit", async () => {
      const [pkT, skT] = await s.deriveT(new Uint8Array(32).fill(1), JS);
      let calls = 0;
      const fallback = (k: Uint8Array, u: Uint8Array) => {
        calls++;
        return (JS.fallback as NonNullable<typeof JS.fallback>)(k, u);
      };
      const run = async (opts: X25519Options) => {
        const sender = await s.createTEncapsulator(pkT, opts);
        const recipient = await s.createTDecapsulator(skT, opts);
        const [ct, ss] = await sender.encap();
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
      };
      // The Web Cryptography API has X25519 on the runtimes of the tests:
      // the fallback is not used unless it is forced.
      await polluted({ forceFallback: true }, () => run({ fallback }));
      await run(
        Object.assign(Object.create({ forceFallback: true }), { fallback }),
      );
      assertEquals(calls, 0);
      await run({ fallback, forceFallback: true });
      assertNotEquals(calls, 0);
    });
  });
});

it("rejects the removed option without reading its value", async () => {
  const opts = {
    get useWebCrypto(): never {
      throw new Error("unexpected getter");
    },
  } as never;
  await assertRejects(
    () => generateMlKem768X25519KeyPair(opts),
    HybridKemError,
    "useWebCrypto was removed",
  );
  await assertRejects(
    () => createX25519Encapsulator(new Uint8Array(32), opts),
    HybridKemError,
    "useWebCrypto was removed",
  );
});
