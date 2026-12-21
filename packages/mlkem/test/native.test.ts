import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import {
  type MlKemDecapFallback,
  type MlKemEncapFallback,
  MlKemError,
} from "../mod.ts";
import { MlKemBase } from "../src/mlKemBase.ts";
import { nativeByDefault } from "../src/native.ts";
import {
  JS,
  type MlKemSuite,
  type Mode,
  NATIVE,
  PARAMETER_SETS,
  SUITES,
} from "./utils.ts";

const PARAMS = PARAMETER_SETS.map((name) => SUITES[name]);
/** With the fallback, which is used where the native one is not. */
const BOTH: Mode = {};
const MODES: [string, Mode][] = [
  ["with forceFallback", JS],
  ["with a fallback", BOTH],
  ["without a fallback", NATIVE],
];
const UNAVAILABLE = "of the Web Cryptography API is not available";

type Method =
  | "importKey"
  | "generateKey"
  | "exportKey"
  | "getPublicKey"
  | "encapsulateBits"
  | "decapsulateBits";
type Fn = (...args: unknown[]) => Promise<unknown>;
const proto = SubtleCrypto.prototype as unknown as Record<Method, Fn>;
const originals = {
  importKey: proto.importKey,
  generateKey: proto.generateKey,
  exportKey: proto.exportKey,
  getPublicKey: proto.getPublicKey,
  encapsulateBits: proto.encapsulateBits,
  decapsulateBits: proto.decapsulateBits,
};

/** Whether the runtime implements the parameter set of ML-KEM. */
async function hasNative(name: string, pk: Uint8Array): Promise<boolean> {
  if (typeof originals.encapsulateBits !== "function") return false;
  try {
    await crypto.subtle.importKey(
      "raw-public" as "raw",
      pk as Uint8Array<ArrayBuffer>,
      { name },
      false,
      ["encapsulateBits" as KeyUsage],
    );
    return true;
  } catch {
    return false;
  }
}

/**
 * Whether the native one is tried in a mode: where the runtime has the
 * operations of ML-KEM, which may lack the parameter set, as Bun and
 * Chromium lack ML-KEM-512. With a fallback, it is not where Node.js prints
 * a warning.
 */
function tried(name: string, mode: Mode): boolean {
  return typeof originals.encapsulateBits === "function" &&
    typeof originals.decapsulateBits === "function" &&
    mode.forceFallback !== true &&
    (mode.fallback === false || nativeByDefault(name));
}

/** Whether the native one does the operations of the parameter set. */
async function delegates(p: MlKemSuite, mode: Mode): Promise<boolean> {
  const [pk] = await p.generateKeyPair(JS);
  return tried(p.name, mode) && await hasNative(p.name, pk);
}

/** Counts the ML-KEM calls of a SubtleCrypto method, optionally faking them. */
function stub(
  method: Method,
  fake?: (args: unknown[]) => Promise<unknown>,
): { calls: number } {
  const counter = { calls: 0 };
  const original = originals[method];
  proto[method] = function (this: SubtleCrypto, ...args: unknown[]) {
    const alg = method === "importKey"
      ? args[2]
      : method === "exportKey"
      ? (args[1] as CryptoKey).algorithm
      : method === "getPublicKey"
      ? (args[0] as CryptoKey).algorithm
      : args[0];
    const name = (alg as { name?: string }).name ?? "";
    if (!name.startsWith("ML-KEM-")) return original.apply(this, args);
    counter.calls++;
    return fake === undefined ? original.apply(this, args) : fake(args);
  };
  return counter;
}

/** How many times the matrix A is sampled, which decoding a key does once. */
async function countSampling(fn: () => Promise<void>): Promise<number> {
  const base = MlKemBase.prototype;
  const original = base._sampleMatrix;
  let calls = 0;
  base._sampleMatrix = function (...args) {
    calls++;
    return original.apply(this, args);
  };
  try {
    await fn();
  } finally {
    base._sampleMatrix = original;
  }
  return calls;
}

describe("fallback", () => {
  afterEach(() => {
    for (const method of Object.keys(originals) as Method[]) {
      proto[method] = originals[method];
    }
  });

  describe("nativeByDefault", () => {
    it("should be true for the runtimes other than Node.js", () => {
      const node = { versions: { node: "24.3.0" } };
      for (const name of PARAMETER_SETS) {
        assertEquals(nativeByDefault(name, {}), true);
        // Bun and Deno have process.versions.node as well
        assertEquals(nativeByDefault(name, { process: node, Bun: {} }), true);
        assertEquals(nativeByDefault(name, { process: node, Deno: {} }), true);
        // so do LLRT ("0.0.0") and Cloudflare Workers
        const llrt = { versions: { node: "0.0.0", llrt: "0.10.0-beta" } };
        assertEquals(nativeByDefault(name, { process: llrt }), true);
        const navigator = { userAgent: "Cloudflare-Workers" };
        assertEquals(nativeByDefault(name, { process: node, navigator }), true);
        // Cloudflare Workers without navigator (no_global_navigator)
        const Cloudflare = { compatibilityFlags: {} };
        assertEquals(
          nativeByDefault(name, { process: node, Cloudflare }),
          true,
        );
      }
    });

    it("should be false for Node.js which warns of ML-KEM", () => {
      for (const v of ["22.20.0", "24.22.3", "25.9.0", "26.0.0", "26.11.1"]) {
        for (const name of PARAMETER_SETS) {
          const g = { process: { versions: { node: v } } };
          assertEquals(nativeByDefault(name, g), false, `${name} ${v}`);
        }
      }
    });

    it("should be true for Node.js which does not warn of ML-KEM", () => {
      for (const v of ["24.23.0", "24.30.1", "26.12.0", "26.14.0", "27.0.0"]) {
        const g = { process: { versions: { node: v } } };
        assertEquals(nativeByDefault("ML-KEM-768", g), true, v);
        assertEquals(nativeByDefault("ML-KEM-1024", g), true, v);
        // Node.js warns of ML-KEM-512 in every version so far
        assertEquals(nativeByDefault("ML-KEM-512", g), false, v);
      }
    });
  });

  PARAMS.forEach((p) =>
    describe(`${p.name} with a fallback`, () => {
      /** The parameter sets other than the one of the suite. */
      const others = PARAMS.filter((q) => q !== p);

      it("should reject an invalid forceFallback", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // deno-lint-ignore no-explicit-any
        for (const value of ["yes", "auto", 1, 0, null, {}] as any[]) {
          for (const withFallback of [true, false]) {
            const opts = <F>(fallback: F) =>
              withFallback
                ? { fallback, forceFallback: value }
                : { forceFallback: value };
            for (
              const f of [
                () => p.raw.generateKeyPair(opts(p.raw.keyGen)),
                () => p.raw.deriveKeyPair(sk, opts(p.raw.keyGen)),
                () => p.raw.createEncapsulator(pk, opts(p.raw.encap)),
                () => p.raw.createDecapsulator(sk, opts(p.raw.decap)),
                () => p.raw.generateDecapsulator(opts(p.raw.decap)),
              ]
            ) {
              await assertRejects(
                f,
                MlKemError,
                "forceFallback must be a boolean",
              );
            }
          }
        }
      });

      it("should reject forceFallback without a fallback", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const importKey = stub("importKey");
        const generateKey = stub("generateKey");
        const opts = { forceFallback: true };
        for (
          const f of [
            () => p.raw.generateKeyPair(opts),
            () => p.raw.deriveKeyPair(sk, opts),
            () => p.raw.createEncapsulator(pk, opts),
            () => p.raw.createDecapsulator(sk, opts),
            () => p.raw.generateDecapsulator(opts),
          ]
        ) {
          await assertRejects(
            f,
            MlKemError,
            "forceFallback needs the option fallback",
          );
        }
        assertEquals(importKey.calls, 0);
        assertEquals(generateKey.calls, 0);
        // false is as none
        if (await delegates(p, NATIVE)) {
          const sender = await p.raw.createEncapsulator(pk, {
            forceFallback: false,
          });
          const recipient = await p.raw.createDecapsulator(sk, {
            forceFallback: false,
          });
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
        }
      });

      it("should reject a fallback which is not the one of the operation", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const importKey = stub("importKey");
        const generateKey = stub("generateKey");
        const message = `fallback is not the one of ${p.name}`;
        // deno-lint-ignore no-explicit-any
        const invalid: any[] = [
          null,
          true,
          "ML-KEM",
          p.name,
          () => {},
          {},
          { alg: p.name },
          // those of the other operations
          p.raw.keyGen,
          p.raw.encap,
          p.raw.decap,
          // and those of the other parameter sets
          ...others.flatMap((q) => [q.raw.keyGen, q.raw.encap, q.raw.decap]),
        ];
        for (const forceFallback of [undefined, false, true]) {
          for (const fallback of invalid) {
            const opts = { fallback, forceFallback };
            for (
              const [f, own] of [
                [() => p.raw.generateKeyPair(opts), p.raw.keyGen],
                [() => p.raw.deriveKeyPair(sk, opts), p.raw.keyGen],
                [() => p.raw.createEncapsulator(pk, opts), p.raw.encap],
                [() => p.raw.createDecapsulator(sk, opts), p.raw.decap],
                [() => p.raw.generateDecapsulator(opts), p.raw.decap],
              ] as [() => Promise<unknown>, unknown][]
            ) {
              if (fallback !== own) {
                await assertRejects(f, MlKemError, message);
              }
            }
          }
        }
        assertEquals(importKey.calls, 0);
        assertEquals(generateKey.calls, 0);
      });

      it("should ignore the options which the options inherit", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // as with no options: the native one alone
        const native = await delegates(p, NATIVE);
        const objectProto = Object.prototype as {
          fallback?: unknown;
          forceFallback?: unknown;
        };
        const inherited = [
          { forceFallback: true },
          { forceFallback: "yes" },
          { fallback: {} },
          { fallback: p.raw.encap, forceFallback: true },
          { fallback: p.raw.decap, forceFallback: true },
          { fallback: p.raw.keyGen, forceFallback: true },
        ];
        for (const members of inherited) {
          // from Object.prototype, or from a prototype of the options
          for (const polluted of [true, false]) {
            const encap = stub("encapsulateBits");
            const decap = stub("decapsulateBits");
            const generateKey = stub("generateKey");
            const opts = polluted ? {} : Object.create(members);
            if (polluted) Object.assign(objectProto, members);
            const message = `${JSON.stringify(Object.keys(members))}, ` +
              `polluted: ${polluted}`;
            try {
              assertEquals(opts.forceFallback, members.forceFallback);
              assertEquals(opts.fallback, members.fallback);
              if (native) {
                const sender = await p.raw.createEncapsulator(pk, opts);
                const recipient = await p.raw.createDecapsulator(sk, opts);
                const [ct, ss] = await sender.encap();
                assertEquals(await recipient.decap(ct), ss);
                recipient.destroy();
                const [pk2, sk2] = await p.raw.generateKeyPair(opts);
                assertEquals((await p.raw.deriveKeyPair(sk2, opts))[0], pk2);
                const [pk3, recipient3] = await p.raw.generateDecapsulator(
                  opts,
                );
                const [ct3, ss3] = await (await p.createEncapsulator(pk3, JS))
                  .encap();
                assertEquals(await recipient3.decap(ct3), ss3);
                recipient3.destroy();
              } else {
                for (
                  const f of [
                    () => p.raw.createEncapsulator(pk, opts),
                    () => p.raw.createDecapsulator(sk, opts),
                    () => p.raw.generateKeyPair(opts),
                    () => p.raw.deriveKeyPair(sk, opts),
                    () => p.raw.generateDecapsulator(opts),
                  ]
                ) {
                  await assertRejects(f, MlKemError, UNAVAILABLE);
                }
              }
            } finally {
              if (polluted) {
                delete objectProto.fallback;
                delete objectProto.forceFallback;
              }
            }
            assertEquals(encap.calls, native ? 1 : 0, message);
            assertEquals(decap.calls, native ? 2 : 0, message);
            assertEquals(generateKey.calls >= (native ? 2 : 0), true, message);
          }
        }
      });

      it("should read each option once", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const reading = <F>(fallback: F) => {
          const reads = { fallback: 0, forceFallback: 0 };
          return {
            reads,
            opts: {
              get fallback(): F {
                reads.fallback++;
                return fallback;
              },
              get forceFallback(): boolean {
                reads.forceFallback++;
                return false;
              },
            },
          };
        };
        const once = { fallback: 1, forceFallback: 1 };
        const keyGen = reading(p.raw.keyGen);
        const [pk2, sk2] = await p.raw.generateKeyPair(keyGen.opts);
        assertEquals(keyGen.reads, once);
        assertEquals((await p.deriveKeyPair(sk2, JS))[0], pk2);
        const derived = reading(p.raw.keyGen);
        assertEquals(
          await p.raw.deriveKeyPair(sk, derived.opts),
          [pk, sk],
        );
        assertEquals(derived.reads, once);
        const encap = reading(p.raw.encap);
        const sender = await p.raw.createEncapsulator(pk, encap.opts);
        const decap = reading(p.raw.decap);
        const recipient = await p.raw.createDecapsulator(sk, decap.opts);
        for (const seed of [undefined, new Uint8Array(32)]) {
          const [ct, ss] = await sender.encap({ seed });
          assertEquals(await recipient.decap(ct), ss);
        }
        recipient.destroy();
        assertEquals(encap.reads, once);
        assertEquals(decap.reads, once);
        const generated = reading(p.raw.decap);
        (await p.raw.generateDecapsulator(generated.opts))[1].destroy();
        assertEquals(generated.reads, once);
      });

      for (const [title, mode] of MODES) {
        describe(title, () => {
          /** Whether the functions work in the mode on the runtime. */
          const available = async () =>
            mode.fallback !== false || await delegates(p, mode);

          it("should interoperate with this implementation", async () => {
            if (!(await available())) return;
            const [pk, sk] = await p.generateKeyPair(mode);
            assertEquals(pk.byteLength, p.pk);
            assertEquals(sk.byteLength, 64);
            assertEquals(await p.deriveKeyPair(sk, mode), [pk, sk]);
            assertEquals(await p.deriveKeyPair(sk, JS), [pk, sk]);
            const sender = await p.createEncapsulator(pk, mode);
            const js = {
              sender: await p.createEncapsulator(pk, JS),
              recipient: await p.createDecapsulator(sk, JS),
            };
            const recipient = await p.createDecapsulator(sk, mode);
            const [ct, ss] = await sender.encap();
            assertEquals(ct.byteLength, p.ct);
            assertEquals(ss.byteLength, 32);
            assertEquals(await recipient.decap(ct), ss);
            assertEquals(await js.recipient.decap(ct), ss);
            const [jsCt, jsSs] = await js.sender.encap();
            assertEquals(await recipient.decap(jsCt), jsSs);
            recipient.destroy();
            js.recipient.destroy();
            const [pk2, generated] = await p.generateDecapsulator(mode);
            assertEquals(pk2.byteLength, p.pk);
            const [ct2, ss2] = await (await p.createEncapsulator(pk2, JS))
              .encap();
            assertEquals(await generated.decap(ct2), ss2);
            generated.destroy();
          });

          it("should derive a key pair from a copy of the seed", async () => {
            if (!(await available())) return;
            const seed = crypto.getRandomValues(new Uint8Array(64));
            const given = seed.slice();
            const deriving = p.deriveKeyPair(given, mode);
            // reuse the buffer right after the call
            given.fill(0);
            const [pk, sk] = await deriving;
            assertEquals(sk, seed);
            assertEquals(pk, (await p.deriveKeyPair(seed, JS))[0]);
            sk.fill(0);
            assertEquals(given, new Uint8Array(64));
          });

          it("should reject a ciphertext implicitly as this implementation does", async () => {
            if (!(await available())) return;
            const [pk, sk] = await p.generateKeyPair();
            const [ct, ss] = await (await p.createEncapsulator(pk, mode))
              .encap();
            const recipient = await p.createDecapsulator(sk, mode);
            const js = await p.createDecapsulator(sk, JS);
            const modified = ct.slice();
            modified[0] ^= 1;
            const rejected = await recipient.decap(modified);
            assertNotEquals(rejected, ss);
            assertEquals(rejected, await js.decap(modified));
            // and it still decapsulates the ciphertext
            assertEquals(await recipient.decap(ct), ss);
            recipient.destroy();
            js.destroy();
          });

          it("should use the ciphertext as it is when called", async () => {
            if (!(await available())) return;
            const [pk, sk] = await p.generateKeyPair();
            const [ct, ss] = await (await p.createEncapsulator(pk, mode))
              .encap();
            const recipient = await p.createDecapsulator(sk, mode);
            // reuse the buffer right after the call
            const buf = ct.slice();
            const decapsulating = recipient.decap(buf);
            buf.fill(0);
            assertEquals(await decapsulating, ss);
            recipient.destroy();
          });

          it("should use the seed of encap as it is when called", async () => {
            // The Web Cryptography API cannot be given a seed.
            if (mode.fallback === false) return;
            const [pk] = await p.generateKeyPair();
            const seed = crypto.getRandomValues(new Uint8Array(32));
            const known = await (await p.createEncapsulator(pk, JS)).encap({
              seed,
            });
            const sender = await p.createEncapsulator(pk, mode);
            // twice: the first call may create what encapsulates with a seed
            for (let i = 0; i < 2; i++) {
              // reuse the buffer right after the call
              const buf = seed.slice();
              const encapsulating = sender.encap({ seed: buf });
              buf.fill(0);
              assertEquals(await encapsulating, known);
            }
          });

          it("should use the keys as they are when called", async () => {
            if (!(await available())) return;
            const [pk, sk] = await p.generateKeyPair();
            const keys = [pk.slice(), sk.slice()];
            const creating = [
              p.createEncapsulator(keys[0], mode),
              p.createDecapsulator(keys[1], mode),
            ] as const;
            // reuse the buffers right after the calls
            keys.forEach((key) => key.fill(0));
            const [ct, ss] = await (await creating[0]).encap();
            const recipient = await creating[1];
            assertEquals(await recipient.decap(ct), ss);
            const js = await p.createDecapsulator(sk, JS);
            assertEquals(await js.decap(ct), ss);
            recipient.destroy();
            js.destroy();
          });

          it("should reject the keys which this implementation rejects", async () => {
            if (!(await available())) return;
            const [pk, sk] = await p.generateKeyPair();
            // the first coefficient is 0xfff, which is not reduced
            const unreduced = pk.slice();
            unreduced[0] = 0xff;
            unreduced[1] |= 0x0f;
            for (
              const bad of [
                unreduced,
                pk.subarray(1),
                new Uint8Array(pk.length + 1),
              ]
            ) {
              await assertRejects(
                () => p.createEncapsulator(bad, mode),
                MlKemError,
                "invalid encapsulation key",
              );
            }
            for (const size of [0, 63, 65, p.sk - 1, p.sk + 1]) {
              await assertRejects(
                () => p.createDecapsulator(new Uint8Array(size), mode),
                MlKemError,
                "Invalid decapsulation key",
              );
            }
            for (const size of [0, 63, 65]) {
              await assertRejects(
                () => p.deriveKeyPair(new Uint8Array(size), mode),
                MlKemError,
                "seed must be 64 bytes in length",
              );
            }
            const recipient = await p.createDecapsulator(sk, mode);
            for (const size of [0, p.ct - 1, p.ct + 1]) {
              await assertRejects(
                () => recipient.decap(new Uint8Array(size)),
                MlKemError,
                "Invalid ct size",
              );
            }
            recipient.destroy();
          });

          it("should make decap reject after destroy", async () => {
            if (!(await available())) return;
            const [pk, sk] = await p.generateKeyPair();
            const [ct] = await (await p.createEncapsulator(pk, mode)).encap();
            const created = await p.createDecapsulator(sk, mode);
            const [, generated] = await p.generateDecapsulator(mode);
            for (const recipient of [created, generated]) {
              recipient.destroy();
              // again, which does nothing
              recipient.destroy();
              await assertRejects(
                () => recipient.decap(ct),
                MlKemError,
                "the decapsulator has been destroyed",
              );
            }
          });

          it("should delegate where the runtime has the parameter set", async () => {
            const expected = await delegates(p, mode);
            if (!expected && mode.fallback === false) return;
            const [pk, sk] = await p.generateKeyPair(JS);
            const encap = stub("encapsulateBits");
            const decap = stub("decapsulateBits");
            const sender = await p.createEncapsulator(pk, mode);
            const recipient = await p.createDecapsulator(sk, mode);
            let ct = pk;
            let ss = pk;
            // this implementation decodes no key where the native one works
            assertEquals(
              await countSampling(async () => {
                [ct, ss] = await sender.encap();
                assertEquals(await recipient.decap(ct), ss);
              }),
              0,
            );
            assertEquals(encap.calls, expected ? 1 : 0);
            assertEquals(decap.calls, expected ? 1 : 0);
            recipient.destroy();
          });

          it("should generate a key pair natively where the runtime can", async () => {
            const expected = await delegates(p, mode);
            if (!expected && mode.fallback === false) return;
            const generateKey = stub("generateKey");
            const importKey = stub("importKey");
            const getPublicKey = stub("getPublicKey");
            let pair: [Uint8Array, Uint8Array] | undefined;
            let derived: [Uint8Array, Uint8Array] | undefined;
            // this implementation generates it where the native one does not
            assertEquals(
              await countSampling(async () => {
                pair = await p.generateKeyPair(mode);
              }),
              expected ? 0 : 1,
            );
            assertEquals(generateKey.calls, tried(p.name, mode) ? 1 : 0);
            const [pk, sk] = pair as [Uint8Array, Uint8Array];
            assertEquals(pk.byteLength, p.pk);
            assertEquals(sk.byteLength, 64);
            // and so with the public key of a seed
            assertEquals(
              await countSampling(async () => {
                derived = await p.deriveKeyPair(sk, mode);
              }),
              expected ? 0 : 1,
            );
            assertEquals(derived, [pk, sk]);
            assertEquals(importKey.calls, tried(p.name, mode) ? 1 : 0);
            assertEquals(getPublicKey.calls, expected ? 1 : 0);
            // it is the key pair of the seed, in this implementation
            assertEquals((await p.deriveKeyPair(sk, JS))[0], pk);
            const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
            const recipient = await p.createDecapsulator(sk, JS);
            assertEquals(await recipient.decap(ct), ss);
            recipient.destroy();
          });

          it("should delegate for a generated key where the runtime can", async () => {
            const expected = await delegates(p, mode);
            if (!expected && mode.fallback === false) return;
            const generateKey = stub("generateKey");
            const importKey = stub("importKey");
            const decap = stub("decapsulateBits");
            const [pk, recipient] = await p.generateDecapsulator(mode);
            const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
            assertEquals(await recipient.decap(ct), ss);
            // The native one generates the key pair, which is not imported,
            // also where it cannot and the fallback generates it.
            assertEquals(generateKey.calls, tried(p.name, mode) ? 1 : 0);
            assertEquals(importKey.calls, 0);
            assertEquals(decap.calls, expected ? 1 : 0);
            recipient.destroy();
          });
        });
      }

      it("should not touch the native one with forceFallback", async () => {
        const [pk, sk] = await p.generateKeyPair(JS);
        const importKey = stub("importKey");
        const generateKey = stub("generateKey");
        const encap = stub("encapsulateBits");
        const decap = stub("decapsulateBits");
        const sender = await p.createEncapsulator(pk, JS);
        const recipient = await p.createDecapsulator(sk, JS);
        const [ct, ss] = await sender.encap();
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
        (await p.generateDecapsulator(JS))[1].destroy();
        await p.generateKeyPair(JS);
        await p.deriveKeyPair(sk, JS);
        assertEquals(importKey.calls, 0);
        assertEquals(generateKey.calls, 0);
        assertEquals(encap.calls, 0);
        assertEquals(decap.calls, 0);
      });

      it("should keep the seed only for a fallback", async () => {
        const [pk, sk] = await p.generateKeyPair(JS);
        if (!(await delegates(p, NATIVE))) return;
        // The seed is erased where there is nothing to fall back to: the
        // copy which the native one is given is the one which is kept.
        for (const [mode, kept] of [[NATIVE, false], [BOTH, true]] as const) {
          if (!(await delegates(p, mode))) continue;
          const imported: Uint8Array[] = [];
          proto.importKey = function (this: SubtleCrypto, ...args) {
            imported.push(args[1] as Uint8Array);
            return originals.importKey.apply(this, args);
          };
          const recipient = await p.createDecapsulator(sk, mode);
          proto.importKey = originals.importKey;
          assertEquals(imported.length, 1);
          assertEquals(imported[0], kept ? sk : new Uint8Array(64));
          const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
          assertEquals(imported[0], new Uint8Array(64));
        }
      });

      it("should do with a fallback what the native one cannot do", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const encap = stub("encapsulateBits");
        const decap = stub("decapsulateBits");
        const importKey = stub("importKey");
        // an encapsulation with a seed
        const sender = await p.createEncapsulator(pk, BOTH);
        const seed = crypto.getRandomValues(new Uint8Array(32));
        const [ct, ss] = await sender.encap({ seed });
        assertEquals(
          [ct, ss],
          await (await p.createEncapsulator(pk, JS)).encap({ seed }),
        );
        assertEquals(encap.calls, 0);
        // and it still delegates without one
        await sender.encap();
        assertEquals(encap.calls, await delegates(p, BOTH) ? 1 : 0);
        // a private key in the expanded form
        const imported = importKey.calls;
        const recipient = await p.createDecapsulator(
          await p.expandPrivateKey(sk),
          BOTH,
        );
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(importKey.calls, imported);
        assertEquals(decap.calls, 0);
        recipient.destroy();
      });

      it("should reject without a fallback what the native one cannot do", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await delegates(p, NATIVE))) return;
        const sender = await p.createEncapsulator(pk, NATIVE);
        // deno-lint-ignore no-explicit-any
        for (const seed of [new Uint8Array(32), new Uint8Array(0), 1] as any) {
          await assertRejects(
            () => sender.encap({ seed }),
            MlKemError,
            "the Web Cryptography API cannot encapsulate with a seed: pass the option fallback",
          );
        }
        // and it still encapsulates without one
        const [ct, ss] = await sender.encap();
        const importKey = stub("importKey");
        const expanded = await p.expandPrivateKey(sk);
        await assertRejects(
          () => p.createDecapsulator(expanded, NATIVE),
          MlKemError,
          "the Web Cryptography API cannot take a decapsulation key in the expanded form: pass the option fallback",
        );
        assertEquals(importKey.calls, 0);
        const recipient = await p.createDecapsulator(sk, NATIVE);
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
      });

      it("should read a seed of encap once", async () => {
        const [pk] = await p.generateKeyPair();
        const seed = new Uint8Array(32).fill(7);
        const known = await (await p.createEncapsulator(pk, JS)).encap({
          seed,
        });
        for (const mode of [JS, BOTH]) {
          const sender = await p.createEncapsulator(pk, mode);
          let reads = 0;
          const opts = {
            get seed(): Uint8Array {
              reads++;
              return seed;
            },
          };
          assertEquals(await sender.encap(opts), known);
          assertEquals(reads, 1);
          // an inherited one is ignored
          const inherited = Object.create({ seed });
          assertNotEquals(await sender.encap(inherited), known);
        }
      });

      it("should erase its copy of a seed of encap", async () => {
        const [pk] = await p.generateKeyPair();
        if (!(await delegates(p, BOTH))) return;
        const seed = crypto.getRandomValues(new Uint8Array(32));
        const known = await (await p.createEncapsulator(pk, JS)).encap({
          seed,
        });
        // a fallback which keeps what it is given
        const given: Uint8Array[] = [];
        const fallback: MlKemEncapFallback = {
          ...p.raw.encap,
          _encapsulator: async (key) => {
            const soft = await p.raw.encap._encapsulator(key);
            return {
              encap: (opts) => {
                if (opts?.seed !== undefined) given.push(opts.seed);
                return soft.encap(opts);
              },
            };
          },
        };
        const sender = await p.raw.createEncapsulator(pk, { fallback });
        const buf = seed.slice();
        for (let i = 0; i < 2; i++) {
          assertEquals(await sender.encap({ seed: buf }), known);
        }
        // The caller's is neither passed on nor changed.
        assertEquals(buf, seed);
        assertEquals(given.length, 2);
        for (const copy of given) {
          assertEquals(copy === buf, false);
          assertEquals(copy, new Uint8Array(32));
        }
        // and of a seed which is rejected, nothing is passed on
        await assertRejects(
          () => sender.encap({ seed: new Uint8Array(31) }),
          MlKemError,
          "seed must be 32 bytes in length",
        );
        assertEquals(given.length, 2);
      });

      it("should fall back if the runtime does not implement ML-KEM", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // as Chromium and Bun do for ML-KEM-512
        const importKey = stub(
          "importKey",
          () => Promise.reject(new DOMException("no", "NotSupportedError")),
        );
        const generateKey = stub(
          "generateKey",
          () => Promise.reject(new DOMException("no", "NotSupportedError")),
        );
        const encap = stub("encapsulateBits");
        const decap = stub("decapsulateBits");
        const attempted = tried(p.name, BOTH) ? 1 : 0;
        const sender = await p.createEncapsulator(pk, BOTH);
        const recipient = await p.createDecapsulator(sk, BOTH);
        assertEquals(importKey.calls, 2 * attempted);
        const [ct, ss] = await sender.encap();
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
        // key generation as well
        const [pk1, sk1] = await p.generateKeyPair(BOTH);
        assertEquals(await p.deriveKeyPair(sk1, BOTH), [pk1, sk1]);
        assertEquals((await p.deriveKeyPair(sk1, JS))[0], pk1);
        const [pk2, generated] = await p.generateDecapsulator(BOTH);
        const [ct2, ss2] = await (await p.createEncapsulator(pk2, BOTH))
          .encap();
        assertEquals(await generated.decap(ct2), ss2);
        generated.destroy();
        assertEquals(generateKey.calls, 2 * attempted);
        assertEquals(importKey.calls, 4 * attempted);
        assertEquals(encap.calls, 0);
        assertEquals(decap.calls, 0);
      });

      it("should reject without a fallback if the runtime does not implement ML-KEM", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const has = typeof originals.encapsulateBits === "function";
        // as Chromium and Bun do for ML-KEM-512
        const importKey = stub(
          "importKey",
          () => Promise.reject(new DOMException("no", "NotSupportedError")),
        );
        const generateKey = stub(
          "generateKey",
          () => Promise.reject(new DOMException("no", "NotSupportedError")),
        );
        const message = `${p.name} ${UNAVAILABLE}: pass the option fallback`;
        for (
          const f of [
            () => p.createEncapsulator(pk, NATIVE),
            () => p.createDecapsulator(sk, NATIVE),
            () => p.deriveKeyPair(sk, NATIVE),
            () => p.generateKeyPair(NATIVE),
            () => p.generateDecapsulator(NATIVE),
          ]
        ) {
          await assertRejects(f, MlKemError, message);
        }
        assertEquals(importKey.calls, has ? 3 : 0);
        assertEquals(generateKey.calls, has ? 2 : 0);
        // The keys are checked first, as with a fallback.
        if (has) {
          await assertRejects(
            () => p.createEncapsulator(pk.subarray(1), NATIVE),
            MlKemError,
            "invalid encapsulation key",
          );
          await assertRejects(
            () => p.createDecapsulator(sk.subarray(1), NATIVE),
            MlKemError,
            "Invalid decapsulation key",
          );
          await assertRejects(
            () => p.deriveKeyPair(sk.subarray(1), NATIVE),
            MlKemError,
            "seed must be 64 bytes in length",
          );
        }
      });

      it("should fall back if the runtime has no encapsulateBits()", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // as Firefox and WebKit, which have the Web Cryptography API
        const importKey = stub("importKey");
        const generateKey = stub("generateKey");
        const missing = undefined as unknown as Fn;
        proto.encapsulateBits = missing;
        proto.decapsulateBits = missing;
        const sender = await p.createEncapsulator(pk, BOTH);
        const recipient = await p.createDecapsulator(sk, BOTH);
        const [ct, ss] = await sender.encap();
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
        const [pk1, sk1] = await p.generateKeyPair(BOTH);
        assertEquals(await p.deriveKeyPair(sk1, BOTH), [pk1, sk1]);
        (await p.generateDecapsulator(BOTH))[1].destroy();
        // and it rejects without a fallback
        const message = `${p.name} ${UNAVAILABLE}: pass the option fallback`;
        for (
          const f of [
            () => p.createEncapsulator(pk, NATIVE),
            () => p.createDecapsulator(sk, NATIVE),
            () => p.deriveKeyPair(sk, NATIVE),
            () => p.generateKeyPair(NATIVE),
            () => p.generateDecapsulator(NATIVE),
          ]
        ) {
          await assertRejects(f, MlKemError, message);
        }
        assertEquals(importKey.calls, 0);
        assertEquals(generateKey.calls, 0);
      });

      it("should fall back for a public key if the runtime has no getPublicKey()", async () => {
        const [pk, sk] = await p.generateKeyPair(JS);
        if (!(await delegates(p, BOTH))) return;
        const importKey = stub("importKey");
        for (
          const broken of [
            undefined as unknown as Fn,
            () => Promise.reject(new Error("failure")),
          ]
        ) {
          proto.getPublicKey = broken;
          assertEquals(await p.deriveKeyPair(sk, BOTH), [pk, sk]);
          await assertRejects(
            () => p.deriveKeyPair(sk, NATIVE),
            MlKemError,
            UNAVAILABLE,
          );
        }
        // The seed is not imported where there is nothing to ask for.
        assertEquals(importKey.calls, 2);
        // what is not a key
        proto.getPublicKey = () => Promise.resolve({} as unknown as CryptoKey);
        assertEquals(await p.deriveKeyPair(sk, BOTH), [pk, sk]);
      });

      it("should fall back if the native one fails", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await delegates(p, BOTH))) return;
        const encap = stub(
          "encapsulateBits",
          () => Promise.reject(new Error("failure")),
        );
        const decap = stub(
          "decapsulateBits",
          () => Promise.reject(new Error("failure")),
        );
        const sender = await p.createEncapsulator(pk, BOTH);
        const recipient = await p.createDecapsulator(sk, BOTH);
        const js = await p.createDecapsulator(sk, JS);
        for (let i = 0; i < 2; i++) {
          const [ct, ss] = await sender.encap();
          assertEquals(await js.decap(ct), ss);
          // reuse the buffer right after the call
          const buf = ct.slice();
          const decapsulating = recipient.decap(buf);
          buf.fill(0);
          assertEquals(await decapsulating, ss);
        }
        // tried once each, then not again
        assertEquals(encap.calls, 1);
        assertEquals(decap.calls, 1);
        recipient.destroy();
        js.destroy();
      });

      it("should fall back once if the native one fails for calls at once", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await delegates(p, BOTH))) return;
        const encap = stub(
          "encapsulateBits",
          () => Promise.reject(new Error("failure")),
        );
        const decap = stub(
          "decapsulateBits",
          () => Promise.reject(new Error("failure")),
        );
        const sender = await p.createEncapsulator(pk, BOTH);
        const recipient = await p.createDecapsulator(sk, BOTH);
        const js = await p.createDecapsulator(sk, JS);
        // The keys are decoded once each, by the calls which fail first.
        assertEquals(
          await countSampling(async () => {
            const sent = await Promise.all([
              sender.encap(),
              sender.encap(),
              sender.encap(),
            ]);
            const received = await Promise.all(
              sent.map(([ct]) => recipient.decap(ct)),
            );
            for (let i = 0; i < sent.length; i++) {
              assertEquals(received[i], sent[i][1]);
              assertEquals(await js.decap(sent[i][0]), sent[i][1]);
            }
          }),
          2,
        );
        assertEquals(encap.calls, 3);
        assertEquals(decap.calls, 3);
        recipient.destroy();
        js.destroy();
      });

      it("should reject without a fallback if the native one fails", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await delegates(p, NATIVE))) return;
        const sender = await p.createEncapsulator(pk, NATIVE);
        const recipient = await p.createDecapsulator(sk, NATIVE);
        const [ct, ss] = await sender.encap();
        for (
          const fakes of [
            [
              () => Promise.reject(new Error("failure")),
              () => Promise.reject(new Error("failure")),
            ],
            [
              () =>
                Promise.resolve({
                  ciphertext: new ArrayBuffer(p.ct - 1),
                  sharedKey: new ArrayBuffer(32),
                }),
              () => Promise.resolve(new ArrayBuffer(31)),
            ],
          ]
        ) {
          const encap = stub("encapsulateBits", fakes[0]);
          const decap = stub("decapsulateBits", fakes[1]);
          for (let i = 0; i < 2; i++) {
            await assertRejects(
              () => sender.encap(),
              MlKemError,
              "the Web Cryptography API failed to encapsulate",
            );
            await assertRejects(
              () => recipient.decap(ct),
              MlKemError,
              "the Web Cryptography API failed to decapsulate",
            );
          }
          // and they are tried again
          assertEquals(encap.calls, 2);
          assertEquals(decap.calls, 2);
        }
        // The keys are kept for when the native one works again.
        proto.encapsulateBits = originals.encapsulateBits;
        proto.decapsulateBits = originals.decapsulateBits;
        const [ct2, ss2] = await sender.encap();
        assertEquals(await recipient.decap(ct2), ss2);
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
      });

      it("should reject for a natively generated key if the native one fails", async () => {
        for (const mode of [BOTH, NATIVE]) {
          if (!(await delegates(p, mode))) continue;
          const [pk, recipient] = await p.generateDecapsulator(mode);
          const sender = await p.createEncapsulator(pk, JS);
          const [ct, ss] = await sender.encap();
          // The private key is only in the native one: nothing to fall back
          // with, also with a fallback.
          for (
            const fake of [
              () => Promise.reject(new Error("failure")),
              () => Promise.resolve(new ArrayBuffer(31)),
            ]
          ) {
            const decap = stub("decapsulateBits", fake);
            for (let i = 0; i < 2; i++) {
              await assertRejects(
                () => recipient.decap(ct),
                MlKemError,
                "the Web Cryptography API failed to decapsulate",
              );
            }
            // and it is tried again
            assertEquals(decap.calls, 2);
          }
          // The key is kept for when the native one works again.
          proto.decapsulateBits = originals.decapsulateBits;
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
          await assertRejects(
            () => recipient.decap(ct),
            MlKemError,
            "the decapsulator has been destroyed",
          );
        }
      });

      it("should generate a private key which cannot be exported", async () => {
        if (!(await delegates(p, NATIVE))) return;
        const keys: CryptoKey[] = [];
        proto.decapsulateBits = function (this: SubtleCrypto, ...args) {
          keys.push(args[1] as CryptoKey);
          return originals.decapsulateBits.apply(this, args);
        };
        // nor does this implementation derive a key
        assertEquals(
          await countSampling(async () => {
            const [pk, recipient] = await p.generateDecapsulator(NATIVE);
            assertEquals(pk.byteLength, p.pk);
            const [ct, ss] = await (await p.createEncapsulator(pk, NATIVE))
              .encap();
            assertEquals(ss.byteLength, 32);
            assertEquals(await recipient.decap(ct), ss);
            recipient.destroy();
          }),
          0,
        );
        assertEquals(keys.length, 1);
        assertEquals(keys[0].type, "private");
        assertEquals(keys[0].extractable, false);
        assertEquals(keys[0].usages, ["decapsulateBits" as KeyUsage]);
        await assertRejects(() =>
          crypto.subtle.exportKey("raw-seed" as "raw", keys[0])
        );
      });

      it("should import a private key which cannot be exported", async () => {
        const [pk, sk] = await p.generateKeyPair(JS);
        if (!(await delegates(p, NATIVE))) return;
        const keys: CryptoKey[] = [];
        proto.decapsulateBits = function (this: SubtleCrypto, ...args) {
          keys.push(args[1] as CryptoKey);
          return originals.decapsulateBits.apply(this, args);
        };
        const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
        const recipient = await p.createDecapsulator(sk, NATIVE);
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
        assertEquals(keys.length, 1);
        assertEquals(keys[0].extractable, false);
        await assertRejects(() =>
          crypto.subtle.exportKey("raw-seed" as "raw", keys[0])
        );
      });

      it("should fall back for a generated key if the native one cannot generate", async () => {
        if (!(await delegates(p, BOTH))) return;
        const generateKey = stub(
          "generateKey",
          () => Promise.reject(new Error("failure")),
        );
        // The fallback generates the key pair, and keeps it.
        const importKey = stub("importKey");
        const decap = stub("decapsulateBits");
        const [pk, recipient] = await p.generateDecapsulator(BOTH);
        assertEquals(generateKey.calls, 1);
        const sender = await p.createEncapsulator(pk, JS);
        for (let i = 0; i < 2; i++) {
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
        }
        assertEquals(importKey.calls, 0);
        assertEquals(decap.calls, 0);
        recipient.destroy();
        await assertRejects(
          () => p.generateDecapsulator(NATIVE),
          MlKemError,
          UNAVAILABLE,
        );
        await assertRejects(
          () => p.generateKeyPair(NATIVE),
          MlKemError,
          UNAVAILABLE,
        );
      });

      it("should fall back if the native one exports something else", async () => {
        if (!(await delegates(p, BOTH))) return;
        const seeds: Uint8Array[] = [];
        for (const [pkSize, seedSize] of [[p.pk - 1, 64], [p.pk, 63]]) {
          const exportKey = stub("exportKey", (args) => {
            if (args[0] === "raw-public") {
              return Promise.resolve(new ArrayBuffer(pkSize));
            }
            const seed = new Uint8Array(seedSize).fill(0xa5);
            seeds.push(seed);
            return Promise.resolve(seed.buffer);
          });
          const [pk, sk] = await p.generateKeyPair(BOTH);
          assertEquals(exportKey.calls, 2);
          assertEquals(pk.byteLength, p.pk);
          assertEquals(sk.byteLength, 64);
          assertEquals((await p.deriveKeyPair(sk, JS))[0], pk);
          await assertRejects(
            () => p.generateKeyPair(NATIVE),
            MlKemError,
            UNAVAILABLE,
          );
          assertEquals(exportKey.calls, 4);
          if (pkSize !== p.pk) {
            const [pk2, recipient] = await p.generateDecapsulator(BOTH);
            assertEquals(exportKey.calls, 5);
            const [ct, ss] = await (await p.createEncapsulator(pk2, JS))
              .encap();
            assertEquals(await recipient.decap(ct), ss);
            recipient.destroy();
            // the public key of a seed as well
            assertEquals(await p.deriveKeyPair(sk, BOTH), [pk, sk]);
            assertEquals(exportKey.calls, 6);
            await assertRejects(
              () => p.deriveKeyPair(sk, NATIVE),
              MlKemError,
              UNAVAILABLE,
            );
          }
          proto.exportKey = originals.exportKey;
        }
        // The seeds which are not returned are erased.
        assertEquals(seeds.length, 4);
        for (const seed of seeds) {
          assertEquals(seed, new Uint8Array(seed.length));
        }
      });

      it("should fall back if the native one cannot export", async () => {
        if (!(await delegates(p, BOTH))) return;
        const exportKey = stub(
          "exportKey",
          () => Promise.reject(new Error("failure")),
        );
        const [pk, sk] = await p.generateKeyPair(BOTH);
        assertEquals((await p.deriveKeyPair(sk, JS))[0], pk);
        assertEquals(await p.deriveKeyPair(sk, BOTH), [pk, sk]);
        const [pk2, recipient] = await p.generateDecapsulator(BOTH);
        const [ct, ss] = await (await p.createEncapsulator(pk2, JS)).encap();
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
        assertEquals(exportKey.calls, 3);
      });

      it("should decode a key only when the fallback is needed", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await delegates(p, BOTH))) return;
        let sender = await p.createEncapsulator(pk, BOTH);
        let recipient = await p.createDecapsulator(sk, BOTH);
        assertEquals(
          await countSampling(async () => {
            sender = await p.createEncapsulator(pk, BOTH);
            recipient = await p.createDecapsulator(sk, BOTH);
            const [ct, ss] = await sender.encap();
            assertEquals(await recipient.decap(ct), ss);
          }),
          0,
        );
        // once each, when the native one fails
        stub("encapsulateBits", () => Promise.reject(new Error("failure")));
        stub("decapsulateBits", () => Promise.reject(new Error("failure")));
        assertEquals(
          await countSampling(async () => {
            for (let i = 0; i < 2; i++) {
              const [ct, ss] = await sender.encap();
              assertEquals(await recipient.decap(ct), ss);
            }
          }),
          2,
        );
        recipient.destroy();
      });

      it("should fall back if the native one returns something else", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await delegates(p, BOTH))) return;
        const secrets: Uint8Array[] = [];
        const secret = (len: number): ArrayBuffer => {
          const s = new Uint8Array(len).fill(0xa5);
          secrets.push(s);
          return s.buffer;
        };
        const encap = stub("encapsulateBits", () =>
          Promise.resolve({
            ciphertext: new ArrayBuffer(p.ct - 1),
            sharedKey: secret(32),
          }));
        const decap = stub(
          "decapsulateBits",
          () => Promise.resolve(secret(31)),
        );
        const sender = await p.createEncapsulator(pk, BOTH);
        const recipient = await p.createDecapsulator(sk, BOTH);
        for (let i = 0; i < 2; i++) {
          const [ct, ss] = await sender.encap();
          assertEquals(ct.byteLength, p.ct);
          assertEquals(await recipient.decap(ct), ss);
        }
        assertEquals(encap.calls, 1);
        assertEquals(decap.calls, 1);
        // The shared secrets which are not returned are erased.
        assertEquals(secrets.length, 2);
        for (const s of secrets) {
          assertEquals(s, new Uint8Array(s.length));
        }
        recipient.destroy();
      });

      it("should reject decap if destroyed while the native one runs", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const [ct] = await (await p.createEncapsulator(pk, JS)).encap();
        for (const mode of [BOTH, NATIVE]) {
          if (!(await delegates(p, mode))) continue;
          const recipient = await p.createDecapsulator(sk, mode);
          stub("decapsulateBits", () => {
            recipient.destroy();
            return Promise.reject(new Error("failure"));
          });
          await assertRejects(
            () => recipient.decap(ct),
            MlKemError,
            "the decapsulator has been destroyed",
          );
          // also with a key which the native one generated
          const [pk2, generated] = await p.generateDecapsulator(mode);
          const [ct2] = await (await p.createEncapsulator(pk2, JS)).encap();
          stub("decapsulateBits", () => {
            generated.destroy();
            return Promise.reject(new Error("failure"));
          });
          await assertRejects(
            () => generated.decap(ct2),
            MlKemError,
            "the decapsulator has been destroyed",
          );
          proto.decapsulateBits = originals.decapsulateBits;
        }
      });

      it("should erase the key of the fallback when destroyed", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await delegates(p, BOTH))) return;
        const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
        const recipient = await p.createDecapsulator(sk, BOTH);
        stub("decapsulateBits", () => Promise.reject(new Error("failure")));
        // The fallback has decapsulated, and holds the key now.
        assertEquals(await recipient.decap(ct), ss);
        const falling = recipient.decap(ct);
        recipient.destroy();
        await assertRejects(
          () => falling,
          MlKemError,
          "the decapsulator has been destroyed",
        );
        await assertRejects(
          () => recipient.decap(ct),
          MlKemError,
          "the decapsulator has been destroyed",
        );
      });

      it("should erase the key of the fallback before destroy() returns", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await delegates(p, BOTH))) return;
        const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
        // a fallback which counts destroy(), and which is created when the
        // gate opens
        let destroyed = 0;
        let gate: Promise<void> = Promise.resolve();
        let entered = () => {};
        const fallback: MlKemDecapFallback = {
          ...p.raw.decap,
          _decapsulator: async (key) => {
            const soft = await p.raw.decap._decapsulator(key);
            entered();
            await gate;
            return {
              decap: (c) => soft.decap(c),
              destroy: () => {
                destroyed++;
                soft.destroy();
              },
            };
          },
        };
        stub("decapsulateBits", () => Promise.reject(new Error("failure")));

        // The fallback has decapsulated, and holds the key now.
        const recipient = await p.raw.createDecapsulator(sk, { fallback });
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(destroyed, 0);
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
        const pending = await p.raw.createDecapsulator(sk, { fallback });
        const falling = pending.decap(ct);
        await creating;
        pending.destroy();
        assertEquals(destroyed, 0);
        open();
        await assertRejects(
          () => falling,
          MlKemError,
          "the decapsulator has been destroyed",
        );
        assertEquals(destroyed, 1);
        pending.destroy();
        assertEquals(destroyed, 1);
      });
    })
  );
});
