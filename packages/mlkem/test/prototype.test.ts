import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  generateMlKem768KeyPair,
  type MlKemEncapOptions,
  MlKemError,
} from "../mod.ts";
import { JS, PARAMETER_SETS, SUITES } from "./utils.ts";

// What something else has put in Object.prototype, e.g. with a merge of
// untrusted data which is vulnerable to prototype pollution, is neither an
// option of a call nor a part of this implementation.

const PARAMS = PARAMETER_SETS.map((name) => SUITES[name]);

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
  // This test is the first one of the file, so that it runs before the
  // instances which the operations of a parameter set share are created.
  it("does not look up a parameter set in a prototype", async () => {
    // the ranks of the parameter sets
    const members = { 2: { polluted: true }, 3: { polluted: true } };
    const run = async () => {
      const out = [];
      for (const p of PARAMS) {
        const [pk, sk] = await p.generateKeyPair();
        const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
        const recipient = await p.createDecapsulator(sk, JS);
        out.push([ss, await recipient.decap(ct)]);
        recipient.destroy();
      }
      return out;
    };
    const results = [
      ...await polluted(members, run),
      ...await polluted({ 4: { polluted: true } }, run, Array.prototype),
    ];
    assertEquals(results.length, 2 * PARAMS.length);
    for (const [ssS, ssR] of results) {
      assertEquals(ssR, ssS);
    }
  });

  for (const p of PARAMS) {
    describe(p.name, () => {
      it("ignores a seed which the options of encap inherit", async () => {
        const [pk] = await p.generateKeyPair();
        const sender = await p.createEncapsulator(pk, JS);
        const seed = new Uint8Array(32).fill(7);
        const known = await sender.encap({ seed });

        // from Object.prototype
        const [viaObject, viaNone] = await polluted(
          { seed },
          async () => [await sender.encap({}), await sender.encap()],
        );
        assertNotEquals(viaObject, known);
        assertNotEquals(viaNone, known);

        // from a prototype of the options
        const inherited = Object.create({ seed }) as MlKemEncapOptions;
        assertEquals(inherited.seed, seed);
        assertNotEquals(await sender.encap(inherited), known);
      });

      it("uses a seed which the options of encap have themselves", async () => {
        const [pk] = await p.generateKeyPair();
        const sender = await p.createEncapsulator(pk, JS);
        const seed = new Uint8Array(32).fill(7);
        const known = await sender.encap({ seed });

        // also while Object.prototype has another one
        const other = new Uint8Array(32).fill(9);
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

      it("takes options which are not an object as no options", async () => {
        const [pk] = await p.generateKeyPair();
        const sender = await p.createEncapsulator(pk, JS);
        const seed = new Uint8Array(32).fill(7);
        const known = await sender.encap({ seed });
        // deno-lint-ignore no-explicit-any
        for (const opts of [null, undefined, "seed", 1, seed] as any[]) {
          assertNotEquals(await sender.encap(opts), known);
        }
      });
    });
  }
});

it("rejects the removed option without reading its value", async () => {
  const opts = {
    get useWebCrypto(): never {
      throw new Error("unexpected getter");
    },
  } as never;
  await assertRejects(
    () => generateMlKem768KeyPair(opts),
    MlKemError,
    "useWebCrypto was removed",
  );
});
