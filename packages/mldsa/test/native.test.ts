import { assertEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import { MlDsaError } from "../mod.ts";
import { MlDsaBase } from "../src/mlDsaBase.ts";
import { nativeByDefault, useNativeContext } from "../src/native.ts";
import { PARAMETER_SETS, SUITES } from "./utils.ts";

const PARAMS = PARAMETER_SETS.map((name) => SUITES[name]);
const OPTIONS = [true, false, undefined];

const msg = new TextEncoder().encode("hello native");
const context = new TextEncoder().encode("ctx");

/** Whether the runtime implements ML-DSA in the Web Cryptography API. */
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

/** Counts the ML-DSA calls of a SubtleCrypto method, optionally faking them. */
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
    if (!name.startsWith("ML-DSA-")) return original.apply(this, args);
    counter.calls++;
    return fake === undefined ? original.apply(this, args) : fake(args);
  };
  return counter;
}

// ExpandA, which every decoding of a key in this implementation calls once.
const base = MlDsaBase.prototype as unknown as {
  _expandA: (rho: Uint8Array) => unknown;
};
const expandA = base._expandA;

/** Counts the keys which this implementation decodes. */
function countDecoding(): { calls: number } {
  const counter = { calls: 0 };
  base._expandA = function (this: unknown, rho: Uint8Array) {
    counter.calls++;
    return expandA.call(this, rho);
  };
  return counter;
}

/**
 * Gives the copy of a seed which a signer holds: the one which it imports
 * into the Web Cryptography API, as nothing else gives access to it.
 */
function watchSeed(): { seed: Uint8Array | undefined } {
  const held: { seed: Uint8Array | undefined } = { seed: undefined };
  stub("importKey", (args) => {
    if (args[0] === "raw-seed") held.seed = args[1] as Uint8Array;
    return originals.importKey.apply(crypto.subtle, args);
  });
  return held;
}

describe("forceFallback", () => {
  afterEach(() => {
    for (const method of Object.keys(originals) as Method[]) {
      proto[method] = originals[method];
    }
    base._expandA = expandA;
  });

  it("skips native contexts on every Deno version", () => {
    assertEquals(useNativeContext({}), true);
    assertEquals(useNativeContext({ Deno: {} }), false);
    for (const deno of ["2.8.2", "2.9.9", "2.10.0", "3.0.0"]) {
      assertEquals(useNativeContext({ Deno: { version: { deno } } }), false);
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

    it("should be false for Node.js which warns of ML-DSA", () => {
      for (const v of ["22.20.0", "24.22.3", "25.9.0", "26.0.0", "26.11.1"]) {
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

    it("should be true for Node.js which does not warn of ML-DSA", () => {
      for (const v of ["24.23.0", "24.30.1", "26.12.0", "26.14.0", "27.0.0"]) {
        assertEquals(
          nativeByDefault({ process: { versions: { node: v } } }),
          true,
          v,
        );
      }
    });
  });

  PARAMS.forEach((p) =>
    describe(`${p.name} with forceFallback`, () => {
      it("should reject an invalid option", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const invalid = { forceFallback: "yes" as unknown as boolean };
        await assertRejects(() => p.createSigner(sk, invalid), MlDsaError);
        await assertRejects(() => p.createVerifier(pk, invalid), MlDsaError);
        await assertRejects(() => p.generateKeyPair(invalid), MlDsaError);
      });

      for (const option of OPTIONS) {
        describe(`${option}`, () => {
          const opts = { forceFallback: option };

          it("should interoperate with this implementation", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const js = {
              signer: await p.createSigner(sk, { forceFallback: true }),
              verifier: await p.createVerifier(pk, { forceFallback: true }),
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

          it("should use the message as it is when called", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const js = await p.createVerifier(pk, { forceFallback: true });
            for (const o of [{}, { context }]) {
              // reuse the buffer right after the call
              const buf = msg.slice();
              const signing = signer.sign(buf, o);
              buf.fill(0);
              const sig = await signing;
              assertEquals(await js.verify(sig, msg, o), true);
              buf.set(msg);
              const verifying = verifier.verify(sig, buf, o);
              buf.fill(0);
              assertEquals(await verifying, true);
            }
            signer.destroy();
          });

          it("should sign with a seed as this implementation does", async () => {
            const [_pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const js = await p.createSigner(sk, { forceFallback: true });
            const seed = crypto.getRandomValues(new Uint8Array(32));
            assertEquals(
              await signer.sign(msg, { seed, context }),
              await js.sign(msg, { seed, context }),
            );
            signer.destroy();
            js.destroy();
          });

          it("should accept a private key in the expanded form", async () => {
            const [pk, seed] = await p.generateKeyPair();
            const signer = await p.createSigner(
              await p.expandPrivateKey(seed),
              opts,
            );
            const verifier = await p.createVerifier(pk, opts);
            assertEquals(
              await verifier.verify(await signer.sign(msg), msg),
              true,
            );
            signer.destroy();
          });

          it("should make sign reject after destroy", async () => {
            const [_pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            signer.destroy();
            await assertRejects(
              () => signer.sign(msg),
              MlDsaError,
              "the signer has been destroyed",
            );
          });
        });
      }

      it("should delegate unless forceFallback is true", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const native = await hasNative(p.name, pk);
        for (const option of OPTIONS) {
          const sign = stub("sign");
          const verify = stub("verify");
          const signer = await p.createSigner(sk, { forceFallback: option });
          const verifier = await p.createVerifier(pk, {
            forceFallback: option,
          });
          const sig = await signer.sign(msg);
          assertEquals(await verifier.verify(sig, msg), true);
          const expected = native &&
            (!option && nativeByDefault());
          assertEquals(sign.calls, expected ? 1 : 0, `${option}`);
          assertEquals(verify.calls, expected ? 1 : 0, `${option}`);
          signer.destroy();
        }
      });

      it("should not delegate signing with a seed", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const sign = stub("sign");
        const signer = await p.createSigner(sk, { forceFallback: false });
        await signer.sign(msg, { seed: new Uint8Array(32) });
        assertEquals(sign.calls, 0);
        signer.destroy();
      });

      it("should not decode a private key which the native one signs with", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) return;
        const js = await p.createSigner(sk, { forceFallback: true });
        const verifier = await p.createVerifier(pk, { forceFallback: true });
        const decoding = countDecoding();
        const signer = await p.createSigner(sk, { forceFallback: false });
        // without a context, which the native one of Deno 2.9 does not take
        for (let i = 0; i < 2; i++) {
          assertEquals(
            await verifier.verify(await signer.sign(msg), msg),
            true,
          );
        }
        assertEquals(decoding.calls, 0);
        // decoded once it signs by itself, and only once: both of the
        // signatures which are asked for at the same time are of the key
        const seed = new Uint8Array(32).fill(7);
        const expected = await js.sign(msg, { seed });
        const sigs = await Promise.all([
          signer.sign(msg, { seed }),
          signer.sign(msg, { seed }),
        ]);
        assertEquals(sigs, [expected, expected]);
        assertEquals(decoding.calls, 1);
        assertEquals(await signer.sign(msg, { seed }), expected);
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
        assertEquals(decoding.calls, 1);
        signer.destroy();
        js.destroy();
      });

      it("should decode a private key where the native one fails", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) return;
        const verifier = await p.createVerifier(pk, { forceFallback: true });
        const signer = await p.createSigner(sk, { forceFallback: false });
        const decoding = countDecoding();
        stub("sign", () => Promise.reject(new Error("failure")));
        for (let i = 0; i < 2; i++) {
          assertEquals(
            await verifier.verify(await signer.sign(msg), msg),
            true,
          );
        }
        assertEquals(decoding.calls, 1);
        signer.destroy();
      });

      it("should not decode a private key of a signer which is destroyed", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) return;
        const decoding = countDecoding();
        // before it signed by itself, with a seed and without one
        const signer = await p.createSigner(sk, { forceFallback: false });
        signer.destroy();
        for (const o of [{}, { seed: new Uint8Array(32) }]) {
          await assertRejects(
            () => signer.sign(msg, o),
            MlDsaError,
            "the signer has been destroyed",
          );
        }
        // while the native one, which then fails, was signing
        const signer2 = await p.createSigner(sk, { forceFallback: false });
        stub("sign", () => Promise.reject(new Error("failure")));
        const signing = signer2.sign(msg);
        signer2.destroy();
        await assertRejects(
          () => signing,
          MlDsaError,
          "the signer has been destroyed",
        );
        assertEquals(decoding.calls, 0);
      });

      it("should erase the seed of a signer which is destroyed before it decodes the key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) return;
        assertEquals(sk.byteLength, 32);
        const key = sk.slice();
        const decoding = countDecoding();
        const held = watchSeed();
        const signer = await p.createSigner(key, { forceFallback: false });
        // a copy of the private key, which is the caller's
        assertEquals(held.seed !== key, true);
        assertEquals(held.seed, sk);
        // held as long as the native one signs
        await signer.sign(msg);
        assertEquals(held.seed, sk);
        signer.destroy();
        assertEquals(held.seed, new Uint8Array(32));
        assertEquals(decoding.calls, 0);
        assertEquals(key, sk);
      });

      it("should erase the seed once the signer has decoded the key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) return;
        const key = sk.slice();
        const js = await p.createSigner(sk, { forceFallback: true });
        const verifier = await p.createVerifier(pk, { forceFallback: true });
        const seed = new Uint8Array(32).fill(7);
        const expected = await js.sign(msg, { seed });

        // by the first signature which it computes by itself: with a seed
        let held = watchSeed();
        let signer = await p.createSigner(key, { forceFallback: false });
        assertEquals(held.seed, sk);
        assertEquals(await signer.sign(msg, { seed }), expected);
        assertEquals(held.seed, new Uint8Array(32));
        // the key which it was decoded to is the one which it signs with
        assertEquals(await signer.sign(msg, { seed }), expected);
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
        signer.destroy();
        assertEquals(held.seed, new Uint8Array(32));

        // and where the native one fails
        held = watchSeed();
        signer = await p.createSigner(key, { forceFallback: false });
        assertEquals(held.seed, sk);
        stub("sign", () => Promise.reject(new Error("failure")));
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
        assertEquals(held.seed, new Uint8Array(32));
        assertEquals(await signer.sign(msg, { seed }), expected);
        signer.destroy();

        assertEquals(key, sk);
        js.destroy();
      });

      it("should not decode a public key which the native one verifies with", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) return;
        const signer = await p.createSigner(sk, { forceFallback: true });
        const sig = await signer.sign(msg);
        const decoding = countDecoding();
        const verify = stub("verify");
        const verifier = await p.createVerifier(pk, {
          forceFallback: false,
        });
        assertEquals(await verifier.verify(sig, msg), true);
        assertEquals(decoding.calls, 0);

        // decoded once it verifies by itself what the native one rejects,
        // and only once
        const other = new TextEncoder().encode("another message");
        assertEquals(
          await Promise.all([
            verifier.verify(sig, other),
            verifier.verify(sig, other),
          ]),
          [false, false],
        );
        assertEquals(decoding.calls, 1);

        assertEquals(await verifier.verify(sig, other), false);
        assertEquals(await verifier.verify(sig, msg), true);
        assertEquals(decoding.calls, 1);
        // still delegated to, as the two agreed
        assertEquals(verify.calls, 5);

        signer.destroy();
      });

      it("should decode the public key as it was when the verifier was created", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) return;
        const signer = await p.createSigner(sk, { forceFallback: true });
        const sig = await signer.sign(msg);
        const key = pk.slice();
        const verifier = await p.createVerifier(key, { forceFallback: false });
        key.fill(0);
        stub("verify", () => Promise.reject(new Error("failure")));
        assertEquals(await verifier.verify(sig, msg), true);
        signer.destroy();
      });

      it("should not touch the native one if forceFallback is true", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const importKey = stub("importKey");
        const generateKey = stub("generateKey");
        const signer = await p.createSigner(sk, { forceFallback: true });
        await p.createVerifier(pk, { forceFallback: true });
        await p.generateKeyPair({ forceFallback: true });
        assertEquals(importKey.calls, 0);
        assertEquals(generateKey.calls, 0);
        signer.destroy();
      });

      it("should generate a key pair natively unless forceFallback is true", async () => {
        const [pk0] = await p.generateKeyPair({ forceFallback: true });
        for (const option of OPTIONS) {
          const generateKey = stub("generateKey");
          const [pk, sk] = await p.generateKeyPair({ forceFallback: option });
          // It is tried where the runtime may have ML-DSA, and falls back
          // where it has none: on Node.js before 24, for example.
          const delegated = !option && nativeByDefault();
          assertEquals(generateKey.calls, delegated ? 1 : 0, `${option}`);
          assertEquals(pk.byteLength, pk0.byteLength);
          assertEquals(sk.byteLength, 32);
          // and it is the key pair of the seed, in this implementation
          assertEquals((await p.deriveKeyPair(sk))[0], pk);
          const signer = await p.createSigner(sk, { forceFallback: true });
          const verifier = await p.createVerifier(pk, { forceFallback: true });
          assertEquals(
            await verifier.verify(await signer.sign(msg), msg),
            true,
          );
          signer.destroy();
        }
      });

      it("should generate a key pair by itself if the native one cannot", async () => {
        const [pk0] = await p.generateKeyPair({ forceFallback: true });
        const opts = { forceFallback: false };
        // The runtime does not implement ML-DSA.
        let generateKey = stub(
          "generateKey",
          () => Promise.reject(new DOMException("no", "NotSupportedError")),
        );
        let [pk, sk] = await p.generateKeyPair(opts);
        assertEquals(generateKey.calls, nativeByDefault() ? 1 : 0);
        assertEquals((await p.deriveKeyPair(sk))[0], pk);
        if (!nativeByDefault() || !(await hasNative(p.name, pk0))) return;
        // It cannot export a key.
        generateKey = stub("generateKey");
        let exportKey = stub(
          "exportKey",
          () => Promise.reject(new Error("failure")),
        );
        [pk, sk] = await p.generateKeyPair(opts);
        assertEquals(generateKey.calls, 1);
        assertEquals(exportKey.calls, 1);
        assertEquals((await p.deriveKeyPair(sk))[0], pk);
        // It exports something else. The seeds which are not returned are
        // erased.
        const seeds: Uint8Array[] = [];
        for (
          const [pkSize, seedSize] of [[pk0.byteLength - 1, 32], [
            pk0.byteLength,
            31,
          ]]
        ) {
          exportKey = stub("exportKey", (args) => {
            if (args[0] === "raw-public") {
              return Promise.resolve(new ArrayBuffer(pkSize));
            }
            const seed = new Uint8Array(seedSize).fill(0xa5);
            seeds.push(seed);
            return Promise.resolve(seed.buffer);
          });
          [pk, sk] = await p.generateKeyPair(opts);
          assertEquals(exportKey.calls, 2);
          assertEquals(pk.byteLength, pk0.byteLength);
          assertEquals(sk.byteLength, 32);
          assertEquals((await p.deriveKeyPair(sk))[0], pk);
        }
        assertEquals(seeds.length, 2);
        for (const seed of seeds) {
          assertEquals(seed, new Uint8Array(seed.length));
        }
      });

      it("should fall back if the runtime does not implement ML-DSA", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // as WebKit and Bun before 1.4 do
        stub(
          "importKey",
          () => Promise.reject(new TypeError("unknown format")),
        );
        const sign = stub("sign");
        const verify = stub("verify");
        const signer = await p.createSigner(sk, { forceFallback: false });
        const verifier = await p.createVerifier(pk, { forceFallback: false });
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
        assertEquals(sign.calls, 0);
        assertEquals(verify.calls, 0);
        signer.destroy();
      });

      it("should fall back if the native one rejects a context", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) return;
        // as Deno 2.9 does: sign throws, and verify rejects every signature
        const withContext = (args: unknown[]) =>
          (args[0] as { context: Uint8Array }).context.byteLength > 0;
        const sign = stub("sign", (args) =>
          withContext(args)
            ? Promise.reject(
              new DOMException("no context", "NotSupportedError"),
            )
            : originals.sign.apply(crypto.subtle, args));
        const verify = stub("verify", (args) =>
          withContext(args)
            ? Promise.resolve(false)
            : originals.verify.apply(crypto.subtle, args));
        const signer = await p.createSigner(sk, { forceFallback: false });
        const verifier = await p.createVerifier(pk, { forceFallback: false });
        for (let i = 0; i < 2; i++) {
          const sig = await signer.sign(msg, { context });
          assertEquals(await verifier.verify(sig, msg, { context }), true);
        }
        // Skip Deno. Otherwise try just once.
        const attempts = useNativeContext() ? 1 : 0;
        assertEquals(sign.calls, attempts);
        assertEquals(verify.calls, attempts);
        // Empty contexts still take the native path.
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
        assertEquals(sign.calls, attempts + 1);
        assertEquals(verify.calls, attempts + 1);
        signer.destroy();
      });

      it("should verify again what the native one rejects", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) {
          return;
        }
        const verify = stub("verify", () =>
          Promise.resolve(false));
        const signer = await p.createSigner(sk, { forceFallback: true });
        const verifier = await p.createVerifier(pk, {
          forceFallback: false,
        });
        const sig = await signer.sign(msg);
        const buf = msg.slice();
        const verifying = verifier.verify(sig, buf);
        buf.fill(0);
        assertEquals(await verifying, true);

        // not delegated any more
        assertEquals(await verifier.verify(sig, msg), true);
        assertEquals(verify.calls, 1);
        signer.destroy();
      });

      it("should fall back if the native one fails", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!nativeByDefault() || !(await hasNative(p.name, pk))) {
          return;
        }
        const sign = stub("sign", () =>
          Promise.reject(new Error("failure")));
        const verify = stub(
          "verify",
          () => Promise.reject(new Error("failure")),
        );
        const signer = await p.createSigner(sk, { forceFallback: false });
        const verifier = await p.createVerifier(pk, { forceFallback: false });
        for (let i = 0; i < 2; i++) {
          const buf = msg.slice();
          const signing = signer.sign(buf);
          buf.fill(0);
          const sig = await signing;
          buf.set(msg);
          const verifying = verifier.verify(sig, buf);
          buf.fill(0);
          assertEquals(await verifying, true);
        }
        assertEquals(sign.calls, 1);
        assertEquals(verify.calls, 1);
        signer.destroy();
      });
    })
  );
});
