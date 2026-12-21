import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { HqcError } from "../mod.ts";
import type { HqcEncapOptions } from "../mod.ts";
import { HQC_PARAMS } from "./params.ts";

// What something else has put in Object.prototype, e.g. with a merge of
// untrusted data which is vulnerable to prototype pollution, is neither an
// option of a call nor a part of this implementation.

const proto = Object.prototype as unknown as Record<string, unknown>;

/** Runs `fn` with members added to Object.prototype, and removes them. */
async function polluted<T>(
  members: Record<string, unknown>,
  fn: () => Promise<T>,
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
  it("does not look up a parameter set in Object.prototype", async () => {
    const members = Object.fromEntries(
      HQC_PARAMS.map((params) => [params.name, { polluted: true }]),
    );
    const results = await polluted(members, async () => {
      const out = [];
      for (const params of HQC_PARAMS) {
        const [pk, sk] = await params.generateKeyPair();
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        const recipient = await params.createDecapsulator(sk);
        out.push([ss, await recipient.decap(ct)]);
        recipient.destroy();
      }
      return out;
    });
    assertEquals(results.length, HQC_PARAMS.length);
    for (const [ssS, ssR] of results) {
      assertEquals(ssR, ssS);
    }
  });

  for (const params of HQC_PARAMS) {
    describe(params.name, () => {
      it("ignores a seed which the options of encap inherit", async () => {
        const [pk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        const seed = new Uint8Array(params.k1 + 16).fill(7);
        const known = await sender.encap({ seed });

        // from Object.prototype
        const [viaObject, viaNone] = await polluted(
          { seed },
          async () => [await sender.encap({}), await sender.encap()],
        );
        assertNotEquals(viaObject, known);
        assertNotEquals(viaNone, known);

        // from a prototype of the options
        const inherited = Object.create({ seed }) as HqcEncapOptions;
        assertEquals(inherited.seed, seed);
        assertNotEquals(await sender.encap(inherited), known);
      });

      it("uses a seed which the options of encap have themselves", async () => {
        const [pk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        const seed = new Uint8Array(params.k1 + 16).fill(7);
        const known = await sender.encap({ seed });

        // also while Object.prototype has another one
        const other = new Uint8Array(params.k1 + 16).fill(9);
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

      it("ignores a forceFallback which the options inherit", async () => {
        const [pk, sk] = await params.generateKeyPair();
        // An invalid one, which would be rejected if it were taken for an
        // option.
        await assertRejects(
          () =>
            params.createEncapsulator(pk, { forceFallback: "yes" as never }),
          HqcError,
        );
        const run = async (opts: { forceFallback?: boolean }) => {
          const sender = await params.createEncapsulator(pk, opts);
          const recipient = await params.createDecapsulator(sk, opts);
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
          const [pk2, recipient2] = await params.generateDecapsulator(opts);
          const [ct2, ss2] = await (await params.createEncapsulator(pk2))
            .encap();
          assertEquals(await recipient2.decap(ct2), ss2);
          recipient2.destroy();
        };
        // from Object.prototype
        await polluted({ forceFallback: "yes" }, () => run({}));
        // from a prototype of the options
        await run(Object.create({ forceFallback: "yes" }));
      });

      it("takes options which are not an object as no options", async () => {
        const [pk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        const seed = new Uint8Array(params.k1 + 16).fill(7);
        const known = await sender.encap({ seed });
        // deno-lint-ignore no-explicit-any
        for (const opts of [null, undefined, "seed", 1, seed] as any[]) {
          assertNotEquals(await sender.encap(opts), known);
        }
      });
    });
  }
});
