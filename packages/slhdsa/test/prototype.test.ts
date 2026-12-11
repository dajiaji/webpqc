import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  createSlhDsaShake128fSigner,
  createSlhDsaShake128fVerifier,
  generateSlhDsaShake128fKeyPair,
  SlhDsaError,
} from "../mod.ts";
import type { SlhDsaCreateOptions, SlhDsaSignOptions } from "../mod.ts";

// What something else has put in Object.prototype, e.g. with a merge of
// untrusted data which is vulnerable to prototype pollution, is not an
// option of a call.

// Signing takes seconds with a parameter set for small signatures (s), so
// the fastest one is tested here, as in native.test.ts.
const PARAMS = [{
  name: "SLH-DSA-SHAKE-128f",
  n: 16,
  generateKeyPair: generateSlhDsaShake128fKeyPair,
  createSigner: createSlhDsaShake128fSigner,
  createVerifier: createSlhDsaShake128fVerifier,
}];
const JS: SlhDsaCreateOptions = { useWebCrypto: false };

const msg = new TextEncoder().encode("hello prototype");
const context = new TextEncoder().encode("ctx");

/** Runs `fn` with members added to Object.prototype, and removes them. */
async function polluted<T>(
  members: Record<string, unknown>,
  fn: () => Promise<T>,
): Promise<T> {
  const proto = Object.prototype as unknown as Record<string, unknown>;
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

type Method = "importKey" | "generateKey";

/**
 * Runs `fn` and counts the SLH-DSA calls of the methods of SubtleCrypto,
 * which tell whether it delegated to the Web Cryptography API.
 */
async function delegations(fn: () => Promise<unknown>): Promise<number> {
  const proto = SubtleCrypto.prototype as unknown as Record<
    Method,
    (...args: unknown[]) => Promise<unknown>
  >;
  const originals = {
    importKey: proto.importKey,
    generateKey: proto.generateKey,
  };
  let calls = 0;
  for (const method of Object.keys(originals) as Method[]) {
    const original = originals[method];
    proto[method] = function (this: SubtleCrypto, ...args: unknown[]) {
      const alg = method === "importKey" ? args[2] : args[0];
      if (String((alg as { name?: unknown }).name).startsWith("SLH-DSA-")) {
        calls++;
      }
      return original.apply(this, args);
    };
  }
  try {
    await fn();
  } finally {
    for (const method of Object.keys(originals) as Method[]) {
      proto[method] = originals[method];
    }
  }
  return calls;
}

/**
 * Runs `fn` and tells, for each call of sign and verify of SubtleCrypto, the
 * size of the context which the parameters which it was given have
 * themselves, or undefined if they have none: the Web Cryptography API would
 * read one which they inherit as it reads their own, and a runtime may read
 * one of `Object.prototype` where its own copy of the parameters has none.
 */
async function contextsGiven(
  fn: () => Promise<unknown>,
): Promise<(number | undefined)[]> {
  const proto = SubtleCrypto.prototype as unknown as Record<
    "sign" | "verify",
    (...args: unknown[]) => Promise<unknown>
  >;
  const originals = { sign: proto.sign, verify: proto.verify };
  const given: (number | undefined)[] = [];
  for (const method of ["sign", "verify"] as const) {
    const original = originals[method];
    proto[method] = function (this: SubtleCrypto, ...args: unknown[]) {
      const own = Object.getOwnPropertyDescriptor(
        args[0] as object,
        "context",
      );
      given.push((own?.value as Uint8Array | undefined)?.byteLength);
      return original.apply(this, args);
    };
  }
  try {
    await fn();
  } finally {
    proto.sign = originals.sign;
    proto.verify = originals.verify;
  }
  return given;
}

describe("prototype pollution", () => {
  for (const p of PARAMS) {
    describe(p.name, () => {
      it("ignores a seed which the options of sign inherit", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk, JS);
        const seed = new Uint8Array(p.n).fill(7);
        const known = await signer.sign(msg, { seed });
        // The same seed gives the same signature.
        assertEquals(await signer.sign(msg, { seed }), known);

        // from Object.prototype
        const [viaObject, viaNone] = await polluted(
          { seed },
          async () => [await signer.sign(msg, {}), await signer.sign(msg)],
        );
        assertNotEquals(viaObject, known);
        assertNotEquals(viaNone, known);

        // from a prototype of the options
        const inherited = Object.create({ seed }) as SlhDsaSignOptions;
        assertEquals(inherited.seed, seed);
        assertNotEquals(await signer.sign(msg, inherited), known);
        signer.destroy();
      });

      it("uses a seed which the options of sign have themselves", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk, JS);
        const seed = new Uint8Array(p.n).fill(7);
        const known = await signer.sign(msg, { seed });

        // also while Object.prototype has another one
        const other = new Uint8Array(p.n).fill(9);
        assertEquals(
          await polluted({ seed: other }, () => signer.sign(msg, { seed })),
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
        assertEquals(await signer.sign(msg, opts), known);
        assertEquals(reads, 1);
        // and options without a prototype
        const bare = Object.assign(Object.create(null), { seed });
        assertEquals(await signer.sign(msg, bare), known);
        signer.destroy();
      });

      it("ignores a deterministic which the options of sign inherit", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk, JS);
        const known = await signer.sign(msg, { deterministic: true });
        assertEquals(await signer.sign(msg, { deterministic: true }), known);

        // from Object.prototype: randomized, as with no option
        const [viaObject, viaNone] = await polluted(
          { deterministic: true },
          async () => [await signer.sign(msg, {}), await signer.sign(msg)],
        );
        assertNotEquals(viaObject, known);
        assertNotEquals(viaNone, known);
        // and not combined with a seed, which it cannot be
        const seed = new Uint8Array(p.n).fill(7);
        assertEquals(
          await polluted(
            { deterministic: true },
            () => signer.sign(msg, { seed }),
          ),
          await signer.sign(msg, { seed }),
        );

        // from a prototype of the options
        const inherited = Object.create({
          deterministic: true,
        }) as SlhDsaSignOptions;
        assertEquals(inherited.deterministic, true);
        assertNotEquals(await signer.sign(msg, inherited), known);
        signer.destroy();
      });

      it("uses a deterministic which the options of sign have themselves", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk, JS);
        const known = await signer.sign(msg, { deterministic: true });
        assertEquals(
          await polluted(
            { deterministic: false },
            () => signer.sign(msg, { deterministic: true }),
          ),
          known,
        );
        const bare = Object.assign(Object.create(null), {
          deterministic: true,
        });
        assertEquals(await signer.sign(msg, bare), known);
        signer.destroy();
      });

      it("ignores a context which the options inherit", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk, JS);
        const verifier = await p.createVerifier(pk, JS);
        const plain = await signer.sign(msg);
        const withContext = await signer.sign(msg, { context });

        // from Object.prototype, or from a prototype of the options
        const inherited = () => Object.create({ context });
        for (const viaObject of [true, false]) {
          const run = async () => {
            const opts = viaObject ? {} : inherited();
            assertEquals(opts.context, context);
            // signed with no context
            const sig = await signer.sign(msg, opts);
            // and verified with none
            return [
              sig,
              await verifier.verify(plain, msg, viaObject ? {} : inherited()),
              await verifier.verify(
                withContext,
                msg,
                viaObject ? {} : inherited(),
              ),
            ] as const;
          };
          const [sig, plainValid, withContextValid] = viaObject
            ? await polluted({ context }, run)
            : await run();
          assertEquals(await verifier.verify(sig, msg), true);
          assertEquals(await verifier.verify(sig, msg, { context }), false);
          assertEquals(plainValid, true);
          assertEquals(withContextValid, false);
        }
        signer.destroy();
      });

      it("uses a context which the options have themselves", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk, JS);
        const verifier = await p.createVerifier(pk, JS);
        const other = new TextEncoder().encode("other");
        const [sig, valid] = await polluted({ context: other }, async () => {
          const sig = await signer.sign(msg, { context });
          return [sig, await verifier.verify(sig, msg, { context })] as const;
        });
        assertEquals(valid, true);
        assertEquals(await verifier.verify(sig, msg, { context }), true);
        const bare = Object.assign(Object.create(null), { context });
        assertEquals(await verifier.verify(sig, msg, bare), true);
        signer.destroy();
      });

      it("gives the Web Cryptography API no context which it would inherit", async () => {
        // The runtime's own SLH-DSA, where it has one: it reads the context
        // of the parameters of sign and verify as a property, which an
        // object inherits from Object.prototype.
        const native: SlhDsaCreateOptions = { useWebCrypto: true };
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk, native);
        const verifier = await p.createVerifier(pk, native);
        const reference = await p.createSigner(sk, JS);
        const referenceVerifier = await p.createVerifier(pk, JS);
        const plain = await reference.sign(msg);
        const withContext = await reference.sign(msg, { context });

        const sigs: Uint8Array[] = [];
        const valid: boolean[] = [];
        const given = await contextsGiven(() =>
          polluted({ context }, async () => {
            for (
              const opts of [undefined, {}, { context: new Uint8Array(0) }]
            ) {
              // signed with no context
              sigs.push(await signer.sign(msg, opts));
              // and verified with none
              valid.push(
                await verifier.verify(plain, msg, opts),
                await verifier.verify(withContext, msg, opts),
              );
            }
          })
        );
        for (const sig of sigs) {
          assertEquals(await referenceVerifier.verify(sig, msg), true);
          assertEquals(
            await referenceVerifier.verify(sig, msg, { context }),
            false,
          );
        }
        assertEquals(valid, [true, false, true, false, true, false]);
        // an empty one of their own, and so none which they would inherit
        assertEquals(given, given.map(() => 0));

        // The context which the options have themselves is the one which is
        // given, also while Object.prototype has another one.
        const other = new TextEncoder().encode("other");
        const [sig, ok] = await polluted({ context: other }, async () => {
          const sig = await signer.sign(msg, { context });
          return [sig, await verifier.verify(sig, msg, { context })] as const;
        });
        assertEquals(ok, true);
        assertEquals(
          await referenceVerifier.verify(sig, msg, { context }),
          true,
        );
        assertEquals(
          await referenceVerifier.verify(sig, msg, { context: other }),
          false,
        );
        signer.destroy();
        reference.destroy();
      });

      it("ignores a useWebCrypto which the options inherit", async () => {
        // An invalid one, which would be rejected if it were taken for an
        // option.
        await assertRejects(
          () => p.generateKeyPair({ useWebCrypto: "yes" as never }),
          SlhDsaError,
        );
        const run = async (opts: SlhDsaCreateOptions) => {
          const [pk, sk] = await p.generateKeyPair(opts);
          const signer = await p.createSigner(sk, opts);
          const verifier = await p.createVerifier(pk, opts);
          assertEquals(
            await verifier.verify(await signer.sign(msg), msg),
            true,
          );
          signer.destroy();
        };
        // as with no option
        const expected = await delegations(() => run({}));
        for (const option of [false, true, "yes"]) {
          // from Object.prototype
          assertEquals(
            await delegations(() =>
              polluted({ useWebCrypto: option }, () => run({}))
            ),
            expected,
            `${option}`,
          );
          // from a prototype of the options
          assertEquals(
            await delegations(() =>
              run(Object.create({ useWebCrypto: option }))
            ),
            expected,
            `${option}`,
          );
        }
      });

      it("takes options which are not an object as no options", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk, JS);
        const seed = new Uint8Array(p.n).fill(7);
        const known = await signer.sign(msg, { seed });
        // deno-lint-ignore no-explicit-any
        for (const opts of [null, undefined, "seed", 1, seed] as any[]) {
          assertNotEquals(await signer.sign(msg, opts), known);
        }
        signer.destroy();
      });
    });
  }
});
