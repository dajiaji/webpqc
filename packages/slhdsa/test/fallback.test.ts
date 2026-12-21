import { assertEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import {
  createSlhDsaShake128fSigner,
  createSlhDsaShake128fVerifier,
  generateSlhDsaShake128fKeyPair,
  SlhDsaError,
  slhDsaSha2128fSign,
  slhDsaShake128fKeyGen,
  slhDsaShake128fSign,
  slhDsaShake128fVerify,
} from "../mod.ts";

const msg = new Uint8Array([1, 2, 3]);
const seed = new Uint8Array(16);
const software = { fallback: slhDsaShake128fKeyGen, forceFallback: true };

describe("explicit fallback", () => {
  it("requires a matching operation and parameter set even when native is available", async () => {
    const [pk, sk] = await generateSlhDsaShake128fKeyPair(software);
    await assertRejects(
      () => createSlhDsaShake128fSigner(sk, { fallback: slhDsaSha2128fSign }),
      SlhDsaError,
      "fallback",
    );
    await assertRejects(
      () =>
        createSlhDsaShake128fSigner(sk, {
          fallback: slhDsaShake128fVerify as never,
        }),
      SlhDsaError,
      "fallback",
    );
    await assertRejects(
      () =>
        createSlhDsaShake128fVerifier(pk, {
          fallback: slhDsaShake128fKeyGen as never,
        }),
      SlhDsaError,
      "fallback",
    );
    await assertRejects(
      () =>
        generateSlhDsaShake128fKeyPair({
          fallback: slhDsaShake128fSign as never,
        }),
      SlhDsaError,
      "fallback",
    );
    await assertRejects(
      () => createSlhDsaShake128fSigner(sk, { forceFallback: true }),
      SlhDsaError,
      "needs",
    );
    await assertRejects(
      () =>
        createSlhDsaShake128fSigner(
          sk,
          Object.assign(Object.create({ fallback: slhDsaShake128fSign }), {
            forceFallback: true,
          }),
        ),
      SlhDsaError,
      "needs",
    );
  });

  it("rejects unavailable operations without falling back implicitly", async () => {
    const [pk, sk] = await generateSlhDsaShake128fKeyPair(software);
    const proto = SubtleCrypto.prototype;
    const { importKey, generateKey } = proto;
    try {
      proto.importKey = proto.generateKey = (): Promise<never> =>
        Promise.reject(new Error("unsupported"));
      await assertRejects(
        () => generateSlhDsaShake128fKeyPair(),
        SlhDsaError,
        "not available",
      );
      await assertRejects(
        () => createSlhDsaShake128fSigner(sk),
        SlhDsaError,
        "not available",
      );
      await assertRejects(
        () => createSlhDsaShake128fVerifier(pk),
        SlhDsaError,
        "not available",
      );

      const signer = await createSlhDsaShake128fSigner(sk, {
        fallback: slhDsaShake128fSign,
      });
      const verifier = await createSlhDsaShake128fVerifier(pk, {
        fallback: slhDsaShake128fVerify,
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
    const [pk, sk] = await generateSlhDsaShake128fKeyPair(software);
    const proto = SubtleCrypto.prototype;
    const { importKey, sign, verify } = proto;
    let held: Uint8Array | undefined;
    try {
      proto.importKey = () =>
        Promise.reject(new DOMException("invalid", "DataError"));
      await assertRejects(
        () => createSlhDsaShake128fSigner(sk),
        SlhDsaError,
        "invalid private key",
      );
      proto.importKey = ((_format: string, data: Uint8Array) => {
        held = data;
        return Promise.resolve({} as CryptoKey);
      }) as typeof importKey;
      const signer = await createSlhDsaShake128fSigner(sk);
      assertEquals(held, new Uint8Array(sk.length));
      await assertRejects(
        () => signer.sign(msg, { seed }),
        SlhDsaError,
        "fallback",
      );
      await assertRejects(
        () => signer.sign(msg, { deterministic: true }),
        SlhDsaError,
        "fallback",
      );
      const verifier = await createSlhDsaShake128fVerifier(pk);
      const sig = new Uint8Array(17088);
      proto.sign = () => Promise.resolve(sig.buffer);
      // Even a correctly sized first signature needs to verify.
      proto.verify = () => Promise.resolve(false);
      await assertRejects(
        () => signer.sign(msg),
        SlhDsaError,
        "failed to sign",
      );
      proto.verify = () => Promise.resolve(true);
      assertEquals(await signer.sign(msg), sig);
      assertEquals(await verifier.verify(sig, msg), true);
      proto.verify = () => Promise.resolve(false);
      assertEquals(await verifier.verify(sig, msg), false);
      proto.sign = proto.verify = (): Promise<never> =>
        Promise.reject(new Error("unsupported"));
      await assertRejects(
        () => signer.sign(msg),
        SlhDsaError,
        "failed to sign",
      );
      await assertRejects(
        () => verifier.verify(sig, msg),
        SlhDsaError,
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
    () => generateSlhDsaShake128fKeyPair(opts),
    SlhDsaError,
    "useWebCrypto was removed",
  );
});

it("checks contextual signatures without generating a disposable key", async () => {
  const [pk, sk] = await generateSlhDsaShake128fKeyPair(software);
  const signer = await createSlhDsaShake128fSigner(sk, {
    fallback: slhDsaShake128fSign,
    forceFallback: true,
  });
  const context = Uint8Array.of(5);
  const sig = await signer.sign(msg, { context });
  signer.destroy();
  const reference = await createSlhDsaShake128fVerifier(pk, {
    fallback: slhDsaShake128fVerify,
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
  const verifier = await createSlhDsaShake128fVerifier(pk);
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
  if (supported) {
    assertEquals(await verifier.verify(sig, msg, { context }), true);
    const proto = SubtleCrypto.prototype;
    const { generateKey, sign } = proto;
    let calls = 0;
    try {
      proto.generateKey = proto.sign = (): Promise<never> => {
        calls++;
        return Promise.reject(new Error("unexpected operation"));
      };
      assertEquals(
        await verifier.verify(sig, msg.slice(1), { context }),
        false,
      );
      assertEquals(calls, 0);
    } finally {
      proto.generateKey = generateKey;
      proto.sign = sign;
    }
  } else {
    await assertRejects(
      () => verifier.verify(sig, msg, { context }),
      SlhDsaError,
      "not available",
    );
  }
  assertEquals(await verifier.verify(sig, msg), false);
  const portable = await createSlhDsaShake128fVerifier(pk, {
    fallback: slhDsaShake128fVerify,
  });
  assertEquals(await portable.verify(sig, msg, { context }), true);
});
