import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  createHybridKemDecapsulator,
  createHybridKemEncapsulator,
  generateHybridKemKeyPair,
  HybridKemError,
} from "../mod.ts";
import type {
  CreateKemDecapsulator,
  CreateKemEncapsulator,
  DeriveKemKeyPair,
  KemCreateOptions,
  KemEncapOptions,
  X25519CreateOptions,
} from "../mod.ts";
import { PQ_ENCAP_SEED_SIZE, SUITES } from "./utils.ts";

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

      it("ignores a seed which the options of encap inherit", async () => {
        const [pk] = await generateHybridKemKeyPair(s.derivePq, s.deriveT);
        const sender = await createHybridKemEncapsulator(
          pk,
          s.createPqEncapsulator,
          s.createTEncapsulator,
        );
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
        const [pk] = await generateHybridKemKeyPair(s.derivePq, s.deriveT);
        const sender = await createHybridKemEncapsulator(
          pk,
          s.createPqEncapsulator,
          s.createTEncapsulator,
        );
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
        const [pkT] = await s.deriveT(new Uint8Array(s.tSeedSize).fill(1));
        const sender = await s.createTEncapsulator(pkT);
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

      it("ignores a useWebCrypto which the options inherit", async () => {
        const [pk, sk] = await generateHybridKemKeyPair(s.derivePq, s.deriveT);
        // An invalid one, which would be rejected if it were taken for an
        // option.
        await assertRejects(
          () =>
            createHybridKemEncapsulator(
              pk,
              s.createPqEncapsulator,
              s.createTEncapsulator,
              { useWebCrypto: "yes" as never },
            ),
          HybridKemError,
        );
        // With the post-quantum component as it is, whatever it does with
        // options which inherit: the npm build of this package tests with a
        // release of @webpqc/mlkem from npm, and 3.1.0 reads what they
        // inherit.
        const run = async (opts: X25519CreateOptions) => {
          const sender = await createHybridKemEncapsulator(
            pk,
            s.createPqEncapsulator,
            s.createTEncapsulator,
            opts,
          );
          const recipient = await createHybridKemDecapsulator(
            sk,
            s.createPqDecapsulator,
            s.createTDecapsulator,
            opts,
          );
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
          const [pk2, sk2] = await generateHybridKemKeyPair(
            s.derivePq,
            s.deriveT,
            opts,
          );
          assertEquals(pk2.length, pk.length);
          assertEquals(sk2.length, sk.length);
        };
        // false would leave ECDH without the Web Cryptography API, which it
        // needs, and X25519 without any.
        for (const option of [false, true, "yes"]) {
          // from Object.prototype
          await polluted({ useWebCrypto: option }, () => run({}));
          // from a prototype of the options
          await run(Object.create({ useWebCrypto: option }));
        }
      });

      it("gives the post-quantum component no option which it would inherit", async () => {
        const [pk, sk] = await generateHybridKemKeyPair(s.derivePq, s.deriveT);
        // A component which reads its options with what they inherit, as
        // @webpqc/mlkem 3.1.0 does.
        const read: unknown[] = [];
        const reading = (opts: KemCreateOptions | undefined) => {
          read.push(opts?.useWebCrypto);
          if (opts !== undefined) {
            // Nothing but the option, be it inherited.
            const names: string[] = [];
            for (const name in opts) names.push(name);
            assertEquals(names, ["useWebCrypto"]);
          }
        };
        const createPqE: CreateKemEncapsulator = (pk, opts) => {
          reading(opts);
          return s.createPqEncapsulator(pk);
        };
        const createPqD: CreateKemDecapsulator = (sk, opts) => {
          reading(opts);
          return s.createPqDecapsulator(sk);
        };
        const derivePq: DeriveKemKeyPair = (seed, opts) => {
          reading(opts);
          return s.derivePq(seed);
        };
        const run = async (opts: X25519CreateOptions | undefined) => {
          read.length = 0;
          const sender = await createHybridKemEncapsulator(
            pk,
            createPqE,
            s.createTEncapsulator,
            opts,
          );
          // The components of the decapsulator, which it creates when it
          // needs them: never, where the runtime has the hybrid KEM.
          const recipient = await createHybridKemDecapsulator(
            sk,
            createPqD,
            s.createTDecapsulator,
            opts,
          );
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
          // The components of the key generation, which it calls only where
          // the runtime does not generate the key pair.
          await generateHybridKemKeyPair(derivePq, s.deriveT, opts);
          return [...read];
        };
        const members = { useWebCrypto: "yes", seed: new Uint8Array(32) };
        // no option of the caller: none is read, of Object.prototype or of a
        // prototype of the options
        for (const given of await polluted(members, () => run({}))) {
          assertEquals(given, undefined);
        }
        for (const given of await polluted(members, () => run(undefined))) {
          assertEquals(given, undefined);
        }
        for (const given of await run(Object.create(members))) {
          assertEquals(given, undefined);
        }
        // the option of the caller: it is the one which is read
        const own = await polluted(
          members,
          () => run({ useWebCrypto: true }),
        );
        // At least the encapsulator, which always creates its components.
        assertEquals(own.length >= 1, true);
        for (const given of own) {
          assertEquals(given, true);
        }
      });

      it("ignores a function of a component which a prototype has", async () => {
        const hybrid = s.createTEncapsulator.hybrid;
        // A function which is not one of a traditional component.
        const notT = s.createPqEncapsulator as never;
        const [pk] = await generateHybridKemKeyPair(s.derivePq, s.deriveT);
        for (const proto of [Function.prototype, Object.prototype]) {
          await polluted({ hybrid }, async () => {
            await assertRejects(
              () =>
                createHybridKemEncapsulator(pk, s.createPqEncapsulator, notT),
              HybridKemError,
              "must be one of a hybrid KEM",
            );
            await assertRejects(
              () => generateHybridKemKeyPair(s.derivePq, s.derivePq as never),
              HybridKemError,
              "must be one of a hybrid KEM",
            );
          }, proto);
        }
      });
    });
  }

  describe("MLKEM768-X25519", () => {
    const s = SUITES.find((s) => s.name === "MLKEM768-X25519")!;

    it("ignores an x25519 which the options inherit", async () => {
      const [pkT, skT] = await s.deriveT(new Uint8Array(32).fill(1), s.js);
      let calls = 0;
      const x25519 = () => {
        calls++;
        return Promise.resolve(new Uint8Array(32));
      };
      // Without the Web Cryptography API, X25519 needs the option.
      const run = async (opts: X25519CreateOptions) => {
        await assertRejects(
          () => s.createTEncapsulator(pkT, opts),
          HybridKemError,
          "pass the option x25519",
        );
        await assertRejects(
          () => s.createTDecapsulator(skT, opts),
          HybridKemError,
          "pass the option x25519",
        );
      };
      // from Object.prototype
      await polluted({ x25519 }, () => run({ useWebCrypto: false }));
      // from a prototype of the options
      await run(
        Object.assign(Object.create({ x25519 }), { useWebCrypto: false }),
      );
      assertEquals(calls, 0);
    });
  });
});
