import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import { MlKemError } from "../mod.ts";
import type { WebCryptoOption } from "../mod.ts";
import { MlKemBase } from "../src/mlKemBase.ts";
import { nativeByDefault } from "../src/native.ts";
import { JS, PARAMETER_SETS, SUITES } from "./utils.ts";

const PARAMS = PARAMETER_SETS.map((name) => SUITES[name]);
const OPTIONS: WebCryptoOption[] = [false, true, "auto"];

type Method =
  | "importKey"
  | "generateKey"
  | "exportKey"
  | "encapsulateBits"
  | "decapsulateBits";
type Fn = (...args: unknown[]) => Promise<unknown>;
const proto = SubtleCrypto.prototype as unknown as Record<Method, Fn>;
const originals = {
  importKey: proto.importKey,
  generateKey: proto.generateKey,
  exportKey: proto.exportKey,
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
 * Whether `useWebCrypto` makes it try the native one: where the runtime has
 * the operations of ML-KEM, which may lack the parameter set, as Bun and
 * Chromium lack ML-KEM-512.
 */
function tried(name: string, option: WebCryptoOption): boolean {
  return typeof originals.encapsulateBits === "function" &&
    typeof originals.decapsulateBits === "function" &&
    (option === true || (option === "auto" && nativeByDefault(name)));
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

describe("useWebCrypto", () => {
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
    describe(`${p.name} with useWebCrypto`, () => {
      it("should reject an invalid option", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const invalid = { useWebCrypto: "yes" as unknown as boolean };
        await assertRejects(
          () => p.createEncapsulator(pk, invalid),
          MlKemError,
        );
        await assertRejects(
          () => p.createDecapsulator(sk, invalid),
          MlKemError,
        );
        await assertRejects(
          () => p.generateDecapsulator(invalid),
          MlKemError,
        );
      });

      it("should ignore an option which the options inherit", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const native = await hasNative(p.name, pk);
        // as with no option
        const expected = native && nativeByDefault(p.name) ? 1 : 0;
        const objectProto = Object.prototype as { useWebCrypto?: unknown };
        for (const option of [false, true, "yes"]) {
          // from Object.prototype, or from a prototype of the options
          for (const polluted of [true, false]) {
            const encap = stub("encapsulateBits");
            const decap = stub("decapsulateBits");
            const opts = polluted
              ? {}
              : Object.create({ useWebCrypto: option });
            if (polluted) objectProto.useWebCrypto = option;
            try {
              assertEquals(opts.useWebCrypto, option);
              const sender = await p.createEncapsulator(pk, opts);
              const recipient = await p.createDecapsulator(sk, opts);
              const [ct, ss] = await sender.encap();
              assertEquals(await recipient.decap(ct), ss);
              recipient.destroy();
              const [pk2, recipient2] = await p.generateDecapsulator(opts);
              const sender2 = await p.createEncapsulator(pk2, JS);
              const [ct2, ss2] = await sender2.encap();
              assertEquals(await recipient2.decap(ct2), ss2);
              recipient2.destroy();
            } finally {
              if (polluted) delete objectProto.useWebCrypto;
            }
            const message = `${option}, polluted: ${polluted}`;
            assertEquals(encap.calls, expected, message);
            assertEquals(decap.calls, 2 * expected, message);
          }
        }
      });

      for (const option of OPTIONS) {
        describe(`${option}`, () => {
          const opts = { useWebCrypto: option };

          it("should interoperate with this implementation", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const expanded = await p.expandPrivateKey(sk);
            const sender = await p.createEncapsulator(pk, opts);
            const js = {
              sender: await p.createEncapsulator(pk, JS),
              recipient: await p.createDecapsulator(sk, JS),
            };
            for (const key of [sk, expanded]) {
              const recipient = await p.createDecapsulator(key, opts);
              const [ct, ss] = await sender.encap();
              assertEquals(ct.byteLength, p.ct);
              assertEquals(ss.byteLength, 32);
              assertEquals(await recipient.decap(ct), ss);
              assertEquals(await js.recipient.decap(ct), ss);
              const [jsCt, jsSs] = await js.sender.encap();
              assertEquals(await recipient.decap(jsCt), jsSs);
              recipient.destroy();
            }
            js.recipient.destroy();
          });

          it("should reject a ciphertext implicitly as this implementation does", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const [ct, ss] = await (await p.createEncapsulator(pk, opts))
              .encap();
            const recipient = await p.createDecapsulator(sk, opts);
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
            const [pk, sk] = await p.generateKeyPair();
            const [ct, ss] = await (await p.createEncapsulator(pk, opts))
              .encap();
            const recipient = await p.createDecapsulator(sk, opts);
            // reuse the buffer right after the call
            const buf = ct.slice();
            const decapsulating = recipient.decap(buf);
            buf.fill(0);
            assertEquals(await decapsulating, ss);
            recipient.destroy();
          });

          it("should encapsulate with a seed as this implementation does", async () => {
            const [pk] = await p.generateKeyPair();
            const sender = await p.createEncapsulator(pk, opts);
            const js = await p.createEncapsulator(pk, JS);
            const seed = crypto.getRandomValues(new Uint8Array(32));
            assertEquals(
              await sender.encap({ seed }),
              await js.encap({ seed }),
            );
          });

          it("should make decap reject after destroy", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const [ct] = await (await p.createEncapsulator(pk, opts)).encap();
            const recipient = await p.createDecapsulator(sk, opts);
            recipient.destroy();
            await assertRejects(
              () => recipient.decap(ct),
              MlKemError,
              "the decapsulator has been destroyed",
            );
          });
        });
      }

      it("should delegate unless useWebCrypto is false", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const native = await hasNative(p.name, pk);
        for (const option of OPTIONS) {
          const encap = stub("encapsulateBits");
          const decap = stub("decapsulateBits");
          const opts = { useWebCrypto: option };
          const sender = await p.createEncapsulator(pk, opts);
          const recipient = await p.createDecapsulator(sk, opts);
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
          const expected = native &&
            (option === true ||
              (option === "auto" && nativeByDefault(p.name)));
          assertEquals(encap.calls, expected ? 1 : 0, `${option}`);
          assertEquals(decap.calls, expected ? 1 : 0, `${option}`);
          recipient.destroy();
        }
      });

      it("should delegate for a generated key unless useWebCrypto is false", async () => {
        const [pk0] = await p.generateKeyPair();
        const native = await hasNative(p.name, pk0);
        for (const option of OPTIONS) {
          const generateKey = stub("generateKey");
          const importKey = stub("importKey");
          const decap = stub("decapsulateBits");
          const [pk, recipient] = await p.generateDecapsulator({
            useWebCrypto: option,
          });
          const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
          assertEquals(await recipient.decap(ct), ss);
          const attempted = tried(p.name, option);
          const expected = native && attempted;
          // The native one generates the key pair, which is not imported.
          // Where it cannot, this implementation does, and the native one is
          // asked to import it, which fails as well.
          assertEquals(generateKey.calls, attempted ? 1 : 0, `${option}`);
          assertEquals(
            importKey.calls,
            attempted && !native ? 1 : 0,
            `${option}`,
          );
          assertEquals(decap.calls, expected ? 1 : 0, `${option}`);
          recipient.destroy();
        }
      });

      it("should generate a key pair natively unless useWebCrypto is false", async () => {
        const [pk0] = await p.generateKeyPair(JS);
        const native = await hasNative(p.name, pk0);
        for (const option of OPTIONS) {
          const generateKey = stub("generateKey");
          let sampling = 0;
          let pair: [Uint8Array, Uint8Array] = [pk0, pk0];
          sampling = await countSampling(async () => {
            pair = await p.generateKeyPair({ useWebCrypto: option });
          });
          const [pk, sk] = pair;
          const attempted = tried(p.name, option);
          assertEquals(generateKey.calls, attempted ? 1 : 0, `${option}`);
          // this implementation generates it where the native one does not
          assertEquals(sampling, native && attempted ? 0 : 1, `${option}`);
          assertEquals(pk.byteLength, p.pk);
          assertEquals(sk.byteLength, 64);
          // and it is the key pair of the seed, in this implementation
          assertEquals((await p.deriveKeyPair(sk))[0], pk);
          const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
          const recipient = await p.createDecapsulator(sk, JS);
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
        }
      });

      it("should generate a private key which cannot be exported", async () => {
        const [pk0] = await p.generateKeyPair(JS);
        if (!(await hasNative(p.name, pk0))) return;
        const keys: CryptoKey[] = [];
        proto.decapsulateBits = function (this: SubtleCrypto, ...args) {
          keys.push(args[1] as CryptoKey);
          return originals.decapsulateBits.apply(this, args);
        };
        let pk = pk0;
        let ss0 = pk0;
        // nor does this implementation derive a key
        assertEquals(
          await countSampling(async () => {
            const generated = await p.generateDecapsulator({
              useWebCrypto: true,
            });
            pk = generated[0];
            const recipient = generated[1];
            const [ct, ss] = await (await p.createEncapsulator(pk, {
              useWebCrypto: true,
            })).encap();
            ss0 = ss;
            assertEquals(await recipient.decap(ct), ss);
            recipient.destroy();
          }),
          0,
        );
        assertEquals(pk.byteLength, p.pk);
        assertEquals(ss0.byteLength, 32);
        assertEquals(keys.length, 1);
        assertEquals(keys[0].type, "private");
        assertEquals(keys[0].extractable, false);
        assertEquals(keys[0].usages, ["decapsulateBits" as KeyUsage]);
        await assertRejects(() =>
          crypto.subtle.exportKey("raw-seed" as "raw", keys[0])
        );
      });

      it("should not delegate what the native one cannot do", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const encap = stub("encapsulateBits");
        const decap = stub("decapsulateBits");
        const opts = { useWebCrypto: true };
        // an encapsulation with a seed
        const sender = await p.createEncapsulator(pk, opts);
        const [ct, ss] = await sender.encap({ seed: new Uint8Array(32) });
        assertEquals(encap.calls, 0);
        // a private key in the expanded form
        const recipient = await p.createDecapsulator(
          await p.expandPrivateKey(sk),
          opts,
        );
        assertEquals(await recipient.decap(ct), ss);
        assertEquals(decap.calls, 0);
        recipient.destroy();
      });

      it("should not touch the native one if useWebCrypto is false", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const importKey = stub("importKey");
        const generateKey = stub("generateKey");
        await p.createEncapsulator(pk, JS);
        (await p.createDecapsulator(sk, JS)).destroy();
        (await p.generateDecapsulator(JS))[1].destroy();
        await p.generateKeyPair(JS);
        assertEquals(importKey.calls, 0);
        assertEquals(generateKey.calls, 0);
      });

      it("should fall back if the runtime does not implement ML-KEM", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // as Chromium and Bun do for ML-KEM-512
        stub(
          "importKey",
          () => Promise.reject(new DOMException("no", "NotSupportedError")),
        );
        const generateKey = stub(
          "generateKey",
          () => Promise.reject(new DOMException("no", "NotSupportedError")),
        );
        const encap = stub("encapsulateBits");
        const decap = stub("decapsulateBits");
        const opts = { useWebCrypto: true };
        const sender = await p.createEncapsulator(pk, opts);
        const recipient = await p.createDecapsulator(sk, opts);
        const [ct, ss] = await sender.encap();
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
        // key generation as well
        const [pk1, sk1] = await p.generateKeyPair(opts);
        assertEquals((await p.deriveKeyPair(sk1))[0], pk1);
        const [pk2, generated] = await p.generateDecapsulator(opts);
        const [ct2, ss2] = await (await p.createEncapsulator(pk2, opts))
          .encap();
        assertEquals(await generated.decap(ct2), ss2);
        generated.destroy();
        assertEquals(generateKey.calls, 2);
        assertEquals(encap.calls, 0);
        assertEquals(decap.calls, 0);
      });

      it("should fall back if the runtime has no encapsulateBits()", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // as Firefox and WebKit, which have the Web Cryptography API
        const importKey = stub("importKey");
        const generateKey = stub("generateKey");
        const missing = undefined as unknown as Fn;
        proto.encapsulateBits = missing;
        proto.decapsulateBits = missing;
        const opts = { useWebCrypto: true };
        const sender = await p.createEncapsulator(pk, opts);
        const recipient = await p.createDecapsulator(sk, opts);
        const [ct, ss] = await sender.encap();
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
        const [pk1, sk1] = await p.generateKeyPair(opts);
        assertEquals((await p.deriveKeyPair(sk1))[0], pk1);
        (await p.generateDecapsulator(opts))[1].destroy();
        assertEquals(importKey.calls, 0);
        assertEquals(generateKey.calls, 0);
      });

      it("should fall back if the native one fails", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await hasNative(p.name, pk))) return;
        const encap = stub(
          "encapsulateBits",
          () => Promise.reject(new Error("failure")),
        );
        const decap = stub(
          "decapsulateBits",
          () => Promise.reject(new Error("failure")),
        );
        const opts = { useWebCrypto: true };
        const sender = await p.createEncapsulator(pk, opts);
        const recipient = await p.createDecapsulator(sk, opts);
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

      it("should reject for a natively generated key if the native one fails", async () => {
        const [pk, recipient] = await p.generateDecapsulator({
          useWebCrypto: true,
        });
        if (!(await hasNative(p.name, pk))) return;
        const sender = await p.createEncapsulator(pk, JS);
        const [ct, ss] = await sender.encap();
        // The private key is only in the native one: nothing to fall back
        // with.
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
      });

      it("should fall back for a generated key if the native one cannot generate", async () => {
        const [pk0] = await p.generateKeyPair(JS);
        if (!(await hasNative(p.name, pk0))) return;
        const generateKey = stub(
          "generateKey",
          () => Promise.reject(new Error("failure")),
        );
        // This implementation generates the key pair, which the native one
        // imports.
        const importKey = stub("importKey");
        const [pk, recipient] = await p.generateDecapsulator({
          useWebCrypto: true,
        });
        assertEquals(generateKey.calls, 1);
        assertEquals(importKey.calls, 1);
        const decap = stub(
          "decapsulateBits",
          () => Promise.reject(new Error("failure")),
        );
        const sender = await p.createEncapsulator(pk, JS);
        for (let i = 0; i < 2; i++) {
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
        }
        // tried once, then not again
        assertEquals(decap.calls, 1);
        recipient.destroy();
      });

      it("should fall back if the native one exports something else", async () => {
        const [pk0] = await p.generateKeyPair(JS);
        if (!(await hasNative(p.name, pk0))) return;
        const opts = { useWebCrypto: true };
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
          const [pk, sk] = await p.generateKeyPair(opts);
          assertEquals(exportKey.calls, 2);
          assertEquals(pk.byteLength, p.pk);
          assertEquals(sk.byteLength, 64);
          assertEquals((await p.deriveKeyPair(sk))[0], pk);
          if (pkSize !== p.pk) {
            const [pk2, recipient] = await p.generateDecapsulator(opts);
            assertEquals(exportKey.calls, 3);
            const [ct, ss] = await (await p.createEncapsulator(pk2, JS))
              .encap();
            assertEquals(await recipient.decap(ct), ss);
            recipient.destroy();
          }
          proto.exportKey = originals.exportKey;
        }
        // The seeds which are not returned are erased.
        assertEquals(seeds.length, 2);
        for (const seed of seeds) {
          assertEquals(seed, new Uint8Array(seed.length));
        }
      });

      it("should fall back if the native one cannot export", async () => {
        const [pk0] = await p.generateKeyPair(JS);
        if (!(await hasNative(p.name, pk0))) return;
        const opts = { useWebCrypto: true };
        const exportKey = stub(
          "exportKey",
          () => Promise.reject(new Error("failure")),
        );
        const [pk, sk] = await p.generateKeyPair(opts);
        assertEquals((await p.deriveKeyPair(sk))[0], pk);
        const [pk2, recipient] = await p.generateDecapsulator(opts);
        const [ct, ss] = await (await p.createEncapsulator(pk2, JS)).encap();
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
        assertEquals(exportKey.calls, 2);
      });

      it("should decode a key only when this implementation needs it", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await hasNative(p.name, pk))) return;
        const opts = { useWebCrypto: true };
        let sender = await p.createEncapsulator(pk, opts);
        let recipient = await p.createDecapsulator(sk, opts);
        assertEquals(
          await countSampling(async () => {
            sender = await p.createEncapsulator(pk, opts);
            recipient = await p.createDecapsulator(sk, opts);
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
        if (!(await hasNative(p.name, pk))) return;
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
        const opts = { useWebCrypto: true };
        const sender = await p.createEncapsulator(pk, opts);
        const recipient = await p.createDecapsulator(sk, opts);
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
        if (!(await hasNative(p.name, pk))) return;
        const [ct] = await (await p.createEncapsulator(pk, JS)).encap();
        const recipient = await p.createDecapsulator(sk, {
          useWebCrypto: true,
        });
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
        const [pk2, generated] = await p.generateDecapsulator({
          useWebCrypto: true,
        });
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
      });
    })
  );
});
