import { assertEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  deriveMlDsa65KeyPair,
  expandMlDsa65PrivateKey,
  generateMlDsa65KeyPair,
  mlDsa44Sign,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
  MlDsaError,
} from "../mod.ts";
import { isDeno } from "./utils.ts";

const msg = new Uint8Array([1, 2, 3]);
const seed = new Uint8Array(32);
const software = { fallback: mlDsa65KeyGen, forceFallback: true };

describe("explicit fallback", () => {
  it("requires a matching operation and parameter set even when native is available", async () => {
    const [pk, sk] = await generateMlDsa65KeyPair(software);
    await assertRejects(
      () => createMlDsa65Signer(sk, { fallback: mlDsa44Sign }),
      MlDsaError,
      "fallback",
    );
    await assertRejects(
      () => createMlDsa65Signer(sk, { fallback: mlDsa65Verify as never }),
      MlDsaError,
      "fallback",
    );
    await assertRejects(
      () => createMlDsa65Verifier(pk, { fallback: mlDsa65KeyGen as never }),
      MlDsaError,
      "fallback",
    );
    await assertRejects(
      () => generateMlDsa65KeyPair({ fallback: mlDsa65Sign as never }),
      MlDsaError,
      "fallback",
    );
    await assertRejects(
      () => createMlDsa65Signer(sk, { forceFallback: true }),
      MlDsaError,
      "needs",
    );
    await assertRejects(
      () =>
        createMlDsa65Signer(
          sk,
          Object.assign(Object.create({ fallback: mlDsa65Sign }), {
            forceFallback: true,
          }),
        ),
      MlDsaError,
      "needs",
    );
    const expanded = await expandMlDsa65PrivateKey(sk);
    await assertRejects(
      () => createMlDsa65Signer(expanded),
      MlDsaError,
      "expanded",
    );
  });

  it("snapshots a seed before native derivation or fallback", async () => {
    const [pk, sk] = await generateMlDsa65KeyPair(software);
    for (const forceFallback of [false, true]) {
      const input = sk.slice();
      const pending = deriveMlDsa65KeyPair(input, {
        fallback: mlDsa65KeyGen,
        forceFallback,
      });
      input.fill(0);
      assertEquals(await pending, [pk, sk]);
    }
  });

  it("rejects unavailable operations without falling back implicitly", async () => {
    const [pk, sk] = await generateMlDsa65KeyPair(software);
    const proto = SubtleCrypto.prototype;
    const { importKey, generateKey } = proto;
    try {
      proto.importKey = proto.generateKey = (): Promise<never> =>
        Promise.reject(new Error("unsupported"));
      await assertRejects(
        () => generateMlDsa65KeyPair(),
        MlDsaError,
        "not available",
      );
      await assertRejects(
        () => createMlDsa65Signer(sk),
        MlDsaError,
        "not available",
      );
      await assertRejects(
        () => createMlDsa65Verifier(pk),
        MlDsaError,
        "not available",
      );
      await assertRejects(
        () => deriveMlDsa65KeyPair(sk),
        MlDsaError,
        "not available",
      );
      const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
      const verifier = await createMlDsa65Verifier(pk, {
        fallback: mlDsa65Verify,
      });
      const sig = await signer.sign(msg, { seed });
      assertEquals(await verifier.verify(sig, msg), true);
      signer.destroy();
    } finally {
      proto.importKey = importKey;
      proto.generateKey = generateKey;
    }
  });

  it("erases the import copy and rejects signing options that require software", async () => {
    const [pk, sk] = await generateMlDsa65KeyPair(software);
    const proto = SubtleCrypto.prototype;
    const { importKey, sign, verify } = proto;
    let held: Uint8Array | undefined;
    try {
      proto.importKey = () =>
        Promise.reject(new DOMException("invalid", "DataError"));
      await assertRejects(
        () => createMlDsa65Signer(sk),
        MlDsaError,
        "invalid private key",
      );
      proto.importKey = ((_format: string, data: Uint8Array) => {
        held = data;
        return Promise.resolve({} as CryptoKey);
      }) as typeof importKey;
      const signer = await createMlDsa65Signer(sk);
      assertEquals(held, new Uint8Array(sk.length));
      await assertRejects(
        () => signer.sign(msg, { seed }),
        MlDsaError,
        "fallback",
      );

      const verifier = await createMlDsa65Verifier(pk);
      const sig = new Uint8Array(3309);
      proto.sign = () => Promise.resolve(sig.buffer);
      proto.verify = () => Promise.resolve(true);
      assertEquals(await signer.sign(msg), sig);
      assertEquals(await verifier.verify(sig, msg), true);
      proto.verify = () => Promise.resolve(false);
      assertEquals(await verifier.verify(sig, msg), false);
      proto.sign = proto.verify = (): Promise<never> =>
        Promise.reject(new Error("unsupported"));
      await assertRejects(() => signer.sign(msg), MlDsaError, "failed to sign");
      await assertRejects(
        () => verifier.verify(sig, msg),
        MlDsaError,
        "failed to verify",
      );
      signer.destroy();
    } finally {
      proto.importKey = importKey;
      proto.sign = sign;
      proto.verify = verify;
    }
  });
});

it("rejects the removed option without reading its value", async () => {
  const opts = {
    get useWebCrypto(): never {
      throw new Error("unexpected getter");
    },
  } as never;
  await assertRejects(
    () => generateMlDsa65KeyPair(opts),
    MlDsaError,
    "useWebCrypto was removed",
  );
});

it("distinguishes unsupported contexts from invalid signatures", async () => {
  const [pk, sk] = await generateMlDsa65KeyPair(software);
  const signer = await createMlDsa65Signer(sk, {
    fallback: mlDsa65Sign,
    forceFallback: true,
  });
  const context = Uint8Array.of(5);
  const sig = await signer.sign(msg, { context });
  signer.destroy();
  const reference = await createMlDsa65Verifier(pk, {
    fallback: mlDsa65Verify,
    forceFallback: true,
  });
  assertEquals(await reference.verify(sig, msg, { context }), true);
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "raw-public" as "raw",
      pk as Uint8Array<ArrayBuffer>,
      { name: reference.alg },
      false,
      ["verify"],
    );
  } catch {
    return;
  }
  const verifier = await createMlDsa65Verifier(pk);
  const options = { name: reference.alg, context };
  let supported = false;
  try {
    supported = await crypto.subtle.verify(
      options,
      key,
      sig as Uint8Array<ArrayBuffer>,
      msg,
    );
  } catch { /* No native context support. */ }
  if (isDeno()) {
    // The policy remains the same even if Deno adds native context support.
    const nativeSigner = await createMlDsa65Signer(sk);
    try {
      await assertRejects(
        () => nativeSigner.sign(msg, { context }),
        MlDsaError,
        "not available with a non-empty context",
      );
      const empty = { context: new Uint8Array() };
      const plain = await nativeSigner.sign(msg, empty);
      assertEquals(await verifier.verify(plain, msg, empty), true);
    } finally {
      nativeSigner.destroy();
    }
    for (const input of [sig, sig.subarray(1)]) {
      await assertRejects(
        () => verifier.verify(input, msg, { context }),
        MlDsaError,
        "not available with a non-empty context",
      );
    }
  } else if (supported) {
    assertEquals(await verifier.verify(sig, msg, { context }), true);
    assertEquals(await verifier.verify(sig, msg.slice(1), { context }), false);
  } else {
    await assertRejects(
      () => verifier.verify(sig, msg, { context }),
      MlDsaError,
      "not available",
    );
  }
  assertEquals(await verifier.verify(sig, msg), false);
  const portable = await createMlDsa65Verifier(pk, { fallback: mlDsa65Verify });
  assertEquals(await portable.verify(sig, msg, { context }), true);
});
