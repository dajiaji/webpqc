import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import * as slhdsa from "../mod.ts";
import { SlhDsaError } from "../mod.ts";
import type { WebCryptoOption } from "../mod.ts";
import { nativeByDefault } from "../src/native.ts";
import {
  createInternalSigner,
  createRecorded,
  type SlhDsaFunctions,
} from "./utils.ts";

const mod = slhdsa as unknown as Record<string, unknown>;

// The parameter sets with SHAKE, and then the ones with SHA2, which have the
// same sizes.
const PARAMS = ["Shake", "Sha2"].flatMap((hash) =>
  [
    { set: "128s", n: 16, sig: 7856 },
    { set: "128f", n: 16, sig: 17088 },
    { set: "192s", n: 24, sig: 16224 },
    { set: "192f", n: 24, sig: 35664 },
    { set: "256s", n: 32, sig: 29792 },
    { set: "256f", n: 32, sig: 49856 },
  ].map((p) => ({ ...p, hash }))
).map((p) => {
  const fn = `SlhDsa${p.hash}${p.set}`;
  const fns = {
    generateKeyPair: mod[`generate${fn}KeyPair`],
    deriveKeyPair: mod[`derive${fn}KeyPair`],
    createSigner: mod[`create${fn}Signer`],
    createVerifier: mod[`create${fn}Verifier`],
  } as SlhDsaFunctions;
  // "SHAKE-128s", "SHA2-128s", ...: the name of the algorithm after "SLH-DSA-"
  const id = `${p.hash.toUpperCase()}-${p.set}`;
  return { ...p, ...fns, id, name: `SLH-DSA-${id}` };
});

// Signing takes seconds with a parameter set for small signatures (s), so
// only the ones for fast signing sign here, and the details are tested with
// the fastest one: what is delegated does not depend on the hash functions
// of a parameter set, only its name does. See slhdsa.test.ts.
const FAST_PARAMS = PARAMS.filter((p) => p.set.endsWith("f"));
const DETAILED_PARAMS = PARAMS.filter((p) => p.id === "SHAKE-128f");

const OPTIONS: WebCryptoOption[] = [false, true, "auto"];

const msg = new TextEncoder().encode("hello native");
const context = new TextEncoder().encode("ctx");

// deno-lint-ignore no-explicit-any
const internals = (v: unknown): any => v;

/** Whether the runtime implements SLH-DSA in the Web Cryptography API. */
async function hasNative(name: string, pk: Uint8Array): Promise<boolean> {
  try {
    await crypto.subtle.importKey(
      "raw-public" as "raw",
      pk as Uint8Array<ArrayBuffer>,
      { name },
      false,
      ["verify"],
    );
    return true;
  } catch {
    return false;
  }
}

type Method = "importKey" | "generateKey" | "exportKey" | "sign" | "verify";
const proto = SubtleCrypto.prototype as unknown as Record<
  Method,
  (...args: unknown[]) => Promise<unknown>
>;
const originals = {
  importKey: proto.importKey,
  generateKey: proto.generateKey,
  exportKey: proto.exportKey,
  sign: proto.sign,
  verify: proto.verify,
};

/** Counts the SLH-DSA calls of a SubtleCrypto method, optionally faking them. */
function stub(
  method: Method,
  fake?: (args: unknown[]) => Promise<unknown>,
): { calls: number; names: string[] } {
  const counter = { calls: 0, names: [] as string[] };
  const original = originals[method];
  proto[method] = function (this: SubtleCrypto, ...args: unknown[]) {
    const alg = method === "importKey"
      ? args[2]
      : method === "exportKey"
      ? (args[1] as CryptoKey).algorithm
      : args[0];
    const name = (alg as { name?: string } | undefined)?.name ?? "";
    if (!name.startsWith("SLH-DSA-")) return original.apply(this, args);
    counter.calls++;
    counter.names.push(name);
    return fake === undefined ? original.apply(this, args) : fake(args);
  };
  return counter;
}

/**
 * Makes every runtime take a key of SLH-DSA, for the tests of what is done
 * with a native implementation which fails or gives something wrong.
 */
function fakeKeys(): { calls: number } {
  return stub("importKey", () => Promise.resolve({} as CryptoKey));
}

const random = (size: number) =>
  crypto.getRandomValues(new Uint8Array(size)).buffer;

/**
 * Makes every runtime generate a key pair of SLH-DSA, which exports what
 * `exported` gives: [publicKey, privateKey].
 */
function fakeGeneration(
  exported: () => [Uint8Array, Uint8Array],
): { generateKey: { calls: number }; exportKey: { calls: number } } {
  let pair: [Uint8Array, Uint8Array];
  const generateKey = stub("generateKey", (args) => {
    pair = exported();
    const algorithm = args[0];
    return Promise.resolve({
      publicKey: { type: "public", algorithm },
      privateKey: { type: "private", algorithm },
    });
  });
  const exportKey = stub(
    "exportKey",
    (args) =>
      Promise.resolve(
        pair[(args[1] as CryptoKey).type === "public" ? 0 : 1].buffer,
      ),
  );
  return { generateKey, exportKey };
}

describe("useWebCrypto", () => {
  afterEach(() => {
    for (const method of Object.keys(originals) as Method[]) {
      proto[method] = originals[method];
    }
  });

  describe("nativeByDefault", () => {
    it("should be true for the runtimes other than Node.js", () => {
      assertEquals(nativeByDefault({}), true);
      const node = { versions: { node: "24.3.0" } };
      // Bun and Deno have process.versions.node as well
      assertEquals(nativeByDefault({ process: node, Bun: {} }), true);
      assertEquals(nativeByDefault({ process: node, Deno: {} }), true);
      // so do LLRT ("0.0.0") and Cloudflare Workers
      const llrt = { versions: { node: "0.0.0", llrt: "0.10.0-beta" } };
      assertEquals(nativeByDefault({ process: llrt }), true);
      const navigator = { userAgent: "Cloudflare-Workers" };
      assertEquals(nativeByDefault({ process: node, navigator }), true);
      // Cloudflare Workers without navigator (no_global_navigator)
      const Cloudflare = { compatibilityFlags: {} };
      assertEquals(nativeByDefault({ process: node, Cloudflare }), true);
    });

    it("should be false for Node.js", () => {
      for (const v of ["22.20.0", "24.23.0", "26.14.0", "27.0.0"]) {
        assertEquals(
          nativeByDefault({ process: { versions: { node: v } } }),
          false,
          v,
        );
        // Node.js has navigator.userAgent as well
        const navigator = { userAgent: `Node.js/${v.split(".")[0]}` };
        assertEquals(
          nativeByDefault({ process: { versions: { node: v } }, navigator }),
          false,
          v,
        );
      }
    });
  });

  PARAMS.forEach((p) =>
    it(`${p.name} should import a key with the name of the parameter set`, async () => {
      // any 2n octets are a public key
      const pk = crypto.getRandomValues(new Uint8Array(2 * p.n));
      const native = await hasNative(p.name, pk);
      const importKey = stub("importKey");
      const verifier = await p.createVerifier(pk, { useWebCrypto: true });
      assertEquals(importKey.names, [p.name]);
      assertEquals(internals(verifier)._native !== undefined, native);
    })
  );

  FAST_PARAMS.forEach((p) =>
    it(`${p.name} should delegate unless useWebCrypto is false`, async () => {
      const [pk, sk] = await p.generateKeyPair();
      const native = await hasNative(p.name, pk);
      for (const option of OPTIONS) {
        const sign = stub("sign");
        const verify = stub("verify");
        const signer = await p.createSigner(sk, { useWebCrypto: option });
        const verifier = await p.createVerifier(pk, { useWebCrypto: option });
        const sig = await signer.sign(msg);
        assertEquals(sig.byteLength, p.sig);
        assertEquals(await verifier.verify(sig, msg), true);
        const expected = native &&
          (option === true || (option === "auto" && nativeByDefault()));
        assertEquals(sign.calls, expected ? 1 : 0, `${option}`);
        assertEquals(verify.calls, expected ? 1 : 0, `${option}`);
        signer.destroy();
      }
    })
  );

  DETAILED_PARAMS.forEach((p) =>
    describe(`${p.name} with useWebCrypto`, () => {
      it("should reject an invalid option", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const invalid = { useWebCrypto: "yes" as unknown as boolean };
        await assertRejects(() => p.createSigner(sk, invalid), SlhDsaError);
        await assertRejects(() => p.createVerifier(pk, invalid), SlhDsaError);
      });

      for (const option of OPTIONS) {
        describe(`${option}`, () => {
          const opts = { useWebCrypto: option };
          const JS = { useWebCrypto: false };

          it("should interoperate with this implementation", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const js = {
              signer: await p.createSigner(sk, JS),
              verifier: await p.createVerifier(pk, JS),
            };
            for (const o of [{}, { context }]) {
              const sig = await signer.sign(msg, o);
              assertEquals(sig.byteLength, p.sig);
              assertEquals(await verifier.verify(sig, msg, o), true);
              assertEquals(await js.verifier.verify(sig, msg, o), true);
              const jsSig = await js.signer.sign(msg, o);
              assertEquals(await verifier.verify(jsSig, msg, o), true);
            }
            signer.destroy();
            js.signer.destroy();
          });

          it("should reject what is not signed", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const sig = await signer.sign(msg, { context });
            const other = new TextEncoder().encode("hello native?");
            const modified = sig.slice();
            modified[0] ^= 1;
            assertEquals(await verifier.verify(sig, other, { context }), false);
            assertEquals(await verifier.verify(sig, msg), false);
            assertEquals(
              await verifier.verify(modified, msg, { context }),
              false,
            );
            assertEquals(
              await verifier.verify(sig.subarray(1), msg, { context }),
              false,
            );
            // and it still accepts the signature
            assertEquals(await verifier.verify(sig, msg, { context }), true);
            signer.destroy();
          });

          it("should use the arguments as they are when called", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const js = await p.createVerifier(pk, JS);
            // reuse the buffers right after the call
            const buf = msg.slice();
            const signing = signer.sign(buf, { context });
            buf.fill(0);
            const sig = await signing;
            assertEquals(await js.verify(sig, msg, { context }), true);
            buf.set(msg);
            const sigBuf = sig.slice();
            const verifying = verifier.verify(sigBuf, buf, { context });
            buf.fill(0);
            sigBuf.fill(0);
            assertEquals(await verifying, true);
            signer.destroy();
          });

          it("should make sign reject after destroy", async () => {
            const [_pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            signer.destroy();
            await assertRejects(
              () => signer.sign(msg),
              SlhDsaError,
              "the signer has been destroyed",
            );
          });
        });
      }

      it("should not delegate signing with a seed or without randomness", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const sign = stub("sign");
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const js = await p.createSigner(sk, { useWebCrypto: false });
        const seed = crypto.getRandomValues(new Uint8Array(p.n));
        for (const o of [{ seed, context }, { deterministic: true }]) {
          assertEquals(await signer.sign(msg, o), await js.sign(msg, o));
        }
        assertEquals(sign.calls, 0);
        signer.destroy();
        js.destroy();
      });

      it("should not touch the native one if useWebCrypto is false", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const importKey = stub("importKey");
        const generateKey = stub("generateKey");
        const signer = await p.createSigner(sk, { useWebCrypto: false });
        await p.createVerifier(pk, { useWebCrypto: false });
        await p.generateKeyPair({ useWebCrypto: false });
        assertEquals(importKey.calls, 0);
        assertEquals(generateKey.calls, 0);
        signer.destroy();
      });

      it("should reject an invalid option of key generation", async () => {
        const invalid = { useWebCrypto: "yes" as unknown as boolean };
        await assertRejects(() => p.generateKeyPair(invalid), SlhDsaError);
      });

      it("should generate a key pair natively unless useWebCrypto is false", async () => {
        const [pk0] = await p.generateKeyPair({ useWebCrypto: false });
        const native = await hasNative(p.name, pk0);
        for (const option of OPTIONS) {
          const generateKey = stub("generateKey");
          const [pk, sk] = await p.generateKeyPair({ useWebCrypto: option });
          const delegated = option === true ||
            (option === "auto" && nativeByDefault());
          assertEquals(generateKey.calls, delegated ? 1 : 0, `${option}`);
          assertEquals(generateKey.names, delegated ? [p.name] : []);
          assertEquals(pk.byteLength, 2 * p.n);
          assertEquals(sk.byteLength, 4 * p.n);
          // and it is the key pair of the seed, in this implementation
          assertEquals(await p.deriveKeyPair(sk.subarray(0, 3 * p.n)), [
            pk,
            sk,
          ]);
          const signer = await p.createSigner(sk, { useWebCrypto: false });
          const verifier = await p.createVerifier(pk, { useWebCrypto: false });
          assertEquals(
            await verifier.verify(await signer.sign(msg), msg),
            true,
          );
          signer.destroy();
          proto.generateKey = originals.generateKey;
        }
        // The runtimes without SLH-DSA are asked as well, and fail.
        if (!native) {
          const generateKey = stub("generateKey");
          const exportKey = stub("exportKey");
          await p.generateKeyPair({ useWebCrypto: true });
          assertEquals(generateKey.calls, 1);
          assertEquals(exportKey.calls, 0);
        }
      });

      it("should return the key pair which the native one generates", async () => {
        const [pk0, sk0] = await p.generateKeyPair({ useWebCrypto: false });
        const { generateKey, exportKey } = fakeGeneration(
          () => [pk0.slice(), sk0.slice()],
        );
        const [pk, sk] = await p.generateKeyPair({ useWebCrypto: true });
        assertEquals(generateKey.calls, 1);
        assertEquals(exportKey.calls, 2);
        assertEquals(pk, pk0);
        assertEquals(sk, sk0);
      });

      it("should generate a key pair by itself if the native one cannot", async () => {
        const opts = { useWebCrypto: true };
        const [pk0, sk0] = await p.generateKeyPair({ useWebCrypto: false });
        const valid = async () => {
          const [pk, sk] = await p.generateKeyPair(opts);
          assertEquals(pk.byteLength, 2 * p.n);
          assertEquals(sk.byteLength, 4 * p.n);
          // not the one of the native one
          assertNotEquals(sk, sk0);
          assertEquals(await p.deriveKeyPair(sk.subarray(0, 3 * p.n)), [
            pk,
            sk,
          ]);
        };
        // The runtime does not implement SLH-DSA.
        const generateKey = stub(
          "generateKey",
          () => Promise.reject(new DOMException("no", "NotSupportedError")),
        );
        await valid();
        assertEquals(generateKey.calls, 1);
        // It cannot export a key.
        fakeGeneration(() => [pk0, sk0]);
        const exportKey = stub(
          "exportKey",
          () => Promise.reject(new Error("failure")),
        );
        await valid();
        assertEquals(exportKey.calls, 1);
        // It exports something else: keys of other lengths, and a private
        // key which does not end with the public key. The private keys
        // which are not returned are erased.
        const other = pk0.slice();
        other[0] ^= 1;
        const exported: [Uint8Array, Uint8Array][] = [
          [pk0.subarray(1).slice(), sk0.slice()],
          [pk0.slice(), sk0.subarray(1).slice()],
          [other, sk0.slice()],
        ];
        for (const pair of exported) {
          const fake = fakeGeneration(() => pair);
          await valid();
          assertEquals(fake.generateKey.calls, 1);
          assertEquals(fake.exportKey.calls, 2);
          assertEquals(pair[1], new Uint8Array(pair[1].length));
        }
      });

      it("should fall back if the runtime does not implement SLH-DSA", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // as WebKit does for ML-DSA
        const importKey = stub(
          "importKey",
          () => Promise.reject(new TypeError("unknown format")),
        );
        const sign = stub("sign");
        const verify = stub("verify");
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
        assertEquals(importKey.calls, 2);
        assertEquals(sign.calls, 0);
        assertEquals(verify.calls, 0);
        signer.destroy();
      });

      it("should fall back if the native one rejects a context", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await hasNative(p.name, pk))) return;
        const withContext = (args: unknown[]) =>
          (args[0] as { context: Uint8Array }).context.byteLength > 0;
        const unsupported = () =>
          Promise.reject(new DOMException("no context", "NotSupportedError"));
        // as Deno 2.9 does for ML-DSA: sign throws, and verify rejects every
        // signature, or throws as well
        const rejections = [() => Promise.resolve(false), unsupported];
        for (const rejection of rejections) {
          const sign = stub("sign", (args) =>
            withContext(args)
              ? unsupported()
              : originals.sign.apply(crypto.subtle, args));
          const verify = stub("verify", (args) =>
            withContext(args)
              ? rejection()
              : originals.verify.apply(crypto.subtle, args));
          const signer = await p.createSigner(sk, { useWebCrypto: true });
          const verifier = await p.createVerifier(pk, { useWebCrypto: true });
          const js = await p.createVerifier(pk, { useWebCrypto: false });
          for (let i = 0; i < 2; i++) {
            const sig = await signer.sign(msg, { context });
            assertEquals(await js.verify(sig, msg, { context }), true);
            assertEquals(await verifier.verify(sig, msg, { context }), true);
          }
          // tried once each, then not with a context
          assertEquals(sign.calls, 1);
          assertEquals(verify.calls, 1);
          // and still without one
          const sig = await signer.sign(msg);
          assertEquals(await js.verify(sig, msg), true);
          assertEquals(await verifier.verify(sig, msg), true);
          assertEquals(sign.calls, 2);
          assertEquals(verify.calls, 2);
          signer.destroy();
        }
      });

      it("should verify again what the native one rejects", async () => {
        const [pk, sk] = await p.generateKeyPair();
        fakeKeys();
        // not true: taken for a rejection as well
        for (const answer of [false, 1]) {
          const verify = stub("verify", () =>
            Promise.resolve(answer));
          const signer = await p.createSigner(sk, { useWebCrypto: false });
          const verifier = await p.createVerifier(pk, { useWebCrypto: true });
          const sig = await signer.sign(msg);
          const buf = msg.slice();
          const verifying = verifier.verify(sig, buf);
          buf.fill(0);
          assertEquals(await verifying, true);
          assertEquals(internals(verifier)._native, undefined);
          // not delegated any more
          assertEquals(await verifier.verify(sig, msg), true);
          assertEquals(verify.calls, 1);
          // what is not signed is still rejected
          assertEquals(await verifier.verify(sig, buf), false);
          signer.destroy();
        }
      });

      it("should fall back if the native one fails", async () => {
        const [pk, sk] = await p.generateKeyPair();
        fakeKeys();
        const sign = stub("sign", () =>
          Promise.reject(new Error("failure")));
        const verify = stub(
          "verify",
          () =>
            Promise.reject(new Error("failure")),
        );
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        const buf = msg.slice();
        const signing = signer.sign(buf);
        buf.fill(0);
        const sig = await signing;
        for (let i = 0; i < 2; i++) {
          buf.set(msg);
          const verifying = verifier.verify(sig, buf);
          buf.fill(0);
          assertEquals(await verifying, true);
        }
        // not delegated any more
        await assertRejects(() =>
          signer.sign(msg, { seed: msg }), SlhDsaError);
        assertEquals(sign.calls, 1);
        assertEquals(verify.calls, 1);
        signer.destroy();
      });

      it("should fall back if the native one gives no signature of the key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        fakeKeys();
        const js = await p.createVerifier(pk, { useWebCrypto: false });
        // of another size, of the size of a signature, and no buffer
        const results = [
          () =>
            random(p.sig - 1),
          () => random(p.sig),
          () => "signature",
        ];
        for (const result of results) {
          const sign = stub("sign", () => Promise.resolve(result()));
          const signer = await p.createSigner(sk, { useWebCrypto: true });
          const buf = msg.slice();
          const signing = signer.sign(buf, { context });
          buf.fill(0);
          assertEquals(await js.verify(await signing, msg, { context }), true);
          assertEquals(sign.calls, 1);
          signer.destroy();
        }
      });

      it("should not delegate again after a signature of another key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        fakeKeys();
        const js = await p.createVerifier(pk, { useWebCrypto: false });
        const sign = stub("sign", () => Promise.resolve(random(p.sig)));
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        for (let i = 0; i < 2; i++) {
          assertEquals(await js.verify(await signer.sign(msg), msg), true);
        }
        assertEquals(sign.calls, 1);
        signer.destroy();
      });

      it("should reject a private key whose parts do not belong together", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        // a runtime which does not check the private key when it imports it,
        // and signs with it
        fakeKeys();
        const sign = stub("sign", () => Promise.resolve(random(p.sig)));
        for (const pos of [0, 2 * p.n, 3 * p.n]) {
          const broken = sk.slice();
          broken[pos] ^= 0x01;
          const signer = await p.createSigner(broken, { useWebCrypto: true });
          await assertRejects(
            () => signer.sign(msg),
            SlhDsaError,
            "invalid private key",
          );
        }
        assertEquals(sign.calls, 3);
      });

      it("should verify only the first signature of the native one", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await hasNative(p.name, pk))) return;
        const js = await p.createVerifier(pk, { useWebCrypto: false });
        // the first one without a context, and with one
        const orders = [
          [{}, {}, { context }, {}, { context }],
          [{ context }, { context }, {}],
        ];
        for (const order of orders) {
          const sign = stub("sign");
          const signer = await createInternalSigner(p.id, sk, {
            useWebCrypto: true,
          });
          let verified = 0;
          const verifyWith = internals(signer)._verifyWith;
          internals(signer)._verifyWith = function (...args: unknown[]) {
            verified++;
            return verifyWith.apply(this, args);
          };
          for (const o of order) {
            assertEquals(
              await js.verify(await signer.sign(msg, o), msg, o),
              true,
            );
            assertEquals(verified, 1);
          }
          assertEquals(sign.calls, order.length);
          // what is not of the size of a signature is still not taken
          const short = stub("sign", () => Promise.resolve(random(p.sig - 1)));
          assertEquals(await js.verify(await signer.sign(msg), msg), true);
          assertEquals(short.calls, 1);
          assertEquals(verified, 1);
          signer.destroy();
        }
      });

      it("should not keep a view of the private key while it awaits", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const js = await p.createSigner(sk, { useWebCrypto: false });
        fakeKeys();
        // a native one which signs as this implementation does
        stub(
          "sign",
          async (args) => (await js.sign(args[2] as Uint8Array)).buffer,
        );
        const [signer, held] = await createRecorded(
          sk,
          () => createInternalSigner(p.id, sk, { useWebCrypto: true }),
        );
        const buffers = new Set(held.map((x) => x.buffer));
        // the properties which give access to the buffer of the private key
        const exposed = () =>
          Object.entries(signer).filter(([_name, value]) =>
            ArrayBuffer.isView(value) && buffers.has(value.buffer)
          ).map(([name]) => name);
        // What runs between the verification of the native signature and
        // the end of sign().
        let seen: string[] | undefined;
        const verifyWith = internals(signer)._verifyWith;
        internals(signer)._verifyWith = function (...args: unknown[]) {
          const res = verifyWith.apply(this, args);
          queueMicrotask(() => {
            const pkSeed: Uint8Array = internals(signer)._h._pkSeed;
            seen = [...exposed(), `_pkSeed: ${pkSeed.length}`];
          });
          return res;
        };
        await signer.sign(msg);
        assertEquals(seen, ["_pkSeed: 0"]);
        signer.destroy();
        js.destroy();
      });

      it("should delegate with a context as without one", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const js = {
          signer: await p.createSigner(sk, { useWebCrypto: false }),
          verifier: await p.createVerifier(pk, { useWebCrypto: false }),
        };
        const plain = await js.signer.sign(msg);
        const bound = await js.signer.sign(msg, { context });
        fakeKeys();
        // a native one which does as this implementation does
        const given = (args: unknown[]) => ({
          context: (args[0] as { context: Uint8Array }).context,
        });
        const contexts: unknown[] = [];
        const sign = stub("sign", async (args) => {
          contexts.push(given(args));
          return (await js.signer.sign(args[2] as Uint8Array, given(args)))
            .buffer;
        });
        const verify = stub("verify", (args) => {
          contexts.push(given(args));
          return js.verifier.verify(
            args[2] as Uint8Array,
            args[3] as Uint8Array,
            given(args),
          );
        });
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        let verified = 0;
        const verifyWith = internals(verifier)._verifyWith;
        internals(verifier)._verifyWith = function (...args: unknown[]) {
          verified++;
          return verifyWith.apply(this, args);
        };
        // what the native one accepts is not verified again
        assertEquals(await verifier.verify(bound, msg, { context }), true);
        assertEquals(await verifier.verify(plain, msg), true);
        assertEquals(verified, 0);
        // what it rejects is, and it is still delegated to
        assertEquals(await verifier.verify(plain, msg, { context }), false);
        assertEquals(await verifier.verify(bound, msg), false);
        assertEquals(verified, 2);
        for (const o of [{ context }, {}]) {
          const sig = await signer.sign(msg, o);
          assertEquals(await verifier.verify(sig, msg, o), true);
        }
        assertEquals(verified, 2);
        assertEquals(sign.calls, 2);
        assertEquals(verify.calls, 6);
        // the context is given to the native one, an empty one as well
        const none = { context: new Uint8Array(0) };
        assertEquals(contexts, [
          { context },
          none,
          { context },
          none,
          { context },
          { context },
          none,
          none,
        ]);
        signer.destroy();
        js.signer.destroy();
      });

      it("should take what the native one gives for a context", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const js = {
          signer: await p.createSigner(sk, { useWebCrypto: false }),
          verifier: await p.createVerifier(pk, { useWebCrypto: false }),
        };
        const plain = await js.signer.sign(msg);
        fakeKeys();
        // A native one which ignores the context. Handling it is up to the
        // runtime, so what it gives is not checked here: only the first
        // signature is, for the private key.
        const sign = stub(
          "sign",
          async (args) => (await js.signer.sign(args[2] as Uint8Array)).buffer,
        );
        const verify = stub(
          "verify",
          (args) =>
            js.verifier.verify(args[2] as Uint8Array, args[3] as Uint8Array),
        );
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        assertEquals(
          await js.verifier.verify(await signer.sign(msg), msg),
          true,
        );
        const sig = await signer.sign(msg, { context });
        assertEquals(await js.verifier.verify(sig, msg, { context }), false);
        assertEquals(await js.verifier.verify(sig, msg), true);
        assertEquals(await verifier.verify(plain, msg, { context }), true);
        assertEquals(sign.calls, 2);
        assertEquals(verify.calls, 1);
        signer.destroy();
        js.signer.destroy();
      });

      it("should make sign reject if destroyed while the native one fails", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        fakeKeys();
        let fail: (e: Error) => void = () => {};
        stub("sign", () => new Promise((_resolve, reject) => fail = reject));
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const signing = signer.sign(msg);
        signer.destroy();
        fail(new Error("failure"));
        await assertRejects(
          () => signing,
          SlhDsaError,
          "the signer has been destroyed",
        );
      });
    })
  );
});
