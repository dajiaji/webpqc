import * as m from "./mldsa/mod.js";

const suites = {
  "/mldsa44": {
    generate: m.generateMlDsa44KeyPair,
    derive: m.deriveMlDsa44KeyPair,
    sign: m.createMlDsa44Signer,
    verify: m.createMlDsa44Verifier,
    keyGen: m.mlDsa44KeyGen,
    signing: m.mlDsa44Sign,
    verification: m.mlDsa44Verify,
    expand: m.expandMlDsa44PrivateKey,
  },
  "/mldsa65": {
    generate: m.generateMlDsa65KeyPair,
    derive: m.deriveMlDsa65KeyPair,
    sign: m.createMlDsa65Signer,
    verify: m.createMlDsa65Verifier,
    keyGen: m.mlDsa65KeyGen,
    signing: m.mlDsa65Sign,
    verification: m.mlDsa65Verify,
    expand: m.expandMlDsa65PrivateKey,
  },
  "/mldsa87": {
    generate: m.generateMlDsa87KeyPair,
    derive: m.deriveMlDsa87KeyPair,
    sign: m.createMlDsa87Signer,
    verify: m.createMlDsa87Verifier,
    keyGen: m.mlDsa87KeyGen,
    signing: m.mlDsa87Sign,
    verification: m.mlDsa87Verify,
    expand: m.expandMlDsa87PrivateKey,
  },
};
type Suite = (typeof suites)[keyof typeof suites];

function equal(x: Uint8Array, y: Uint8Array) {
  return x.length === y.length && x.every((b, i) => b === y[i]);
}

// Probe the runtime independently of the package, once per operation.
async function supports(fn: () => Promise<unknown>) {
  try {
    await fn();
    return true;
  } catch {
    return false;
  }
}

async function expectNative(supported: boolean, run: () => Promise<void>) {
  try {
    await run();
  } catch (e) {
    if (
      !supported && e instanceof Error && e.message.includes("not available")
    ) return;
    throw e;
  }
  if (!supported) throw new Error("Unexpected native success");
}

async function check(s: Suite) {
  const msg = new TextEncoder().encode("hello world");
  const context = new TextEncoder().encode("ctx");
  const name = s.signing.alg;
  const [pk, sk] = await s.generate({ fallback: s.keyGen });
  const signer = await s.sign(sk, { fallback: s.signing });
  const verifier = await s.verify(pk, { fallback: s.verification });
  const js = await s.verify(pk, {
    fallback: s.verification,
    forceFallback: true,
  });
  const bound = await signer.sign(msg, { context });
  if (
    !await verifier.verify(bound, msg, { context }) ||
    !await js.verify(bound, msg, { context }) ||
    await verifier.verify(bound, msg) ||
    await verifier.verify(bound, msg.slice(1), { context })
  ) {
    throw new Error("Context verification failed");
  }
  signer.destroy();
  if (await supports(() => signer.sign(msg))) {
    throw new Error("Destroyed signer still signs");
  }

  const derive = (key: Uint8Array) =>
    s.derive(key, { fallback: s.keyGen, forceFallback: true });
  const [derived, secret] = await derive(sk);
  if (!equal(derived, pk) || !equal(secret, sk)) {
    throw new Error("Key derivation failed");
  }

  const subtle = crypto.subtle;
  const privateKey = () =>
    subtle.importKey(
      "raw-seed" as "raw",
      sk as Uint8Array<ArrayBuffer>,
      { name },
      false,
      ["sign"],
    );
  const publicKey = () =>
    subtle.importKey(
      "raw-public" as "raw",
      pk as Uint8Array<ArrayBuffer>,
      { name },
      false,
      ["verify"],
    );
  const canGenerate = (usages: string[]) =>
    supports(async () => {
      const pair = await subtle.generateKey(
        { name },
        true,
        usages,
      ) as CryptoKeyPair;
      await subtle.exportKey("raw-public" as "raw", pair.publicKey);
      await subtle.exportKey("raw-seed" as "raw", pair.privateKey);
    });
  // Some implementations require the public key usage as well.
  const hasGeneration = await canGenerate(["sign"]) ||
    await canGenerate(["sign", "verify"]);
  await expectNative(hasGeneration, async () => {
    const [pub, priv] = await s.generate();
    if (!equal(pub, (await derive(priv))[0])) {
      throw new Error("Native key pair mismatch");
    }
  });

  const expanded = await s.sign(await s.expand(sk), { fallback: s.signing });
  if (!await js.verify(await expanded.sign(msg), msg)) {
    throw new Error("Expanded key signature rejected");
  }
  expanded.destroy();
  const hasDerive = await supports(async () => {
    const api = subtle as SubtleCrypto & {
      getPublicKey(key: CryptoKey, usages: string[]): Promise<CryptoKey>;
    };
    const pub = await api.getPublicKey(await privateKey(), ["verify"]);
    await subtle.exportKey("raw-public" as "raw", pub);
  });
  await expectNative(hasDerive, async () => {
    const [publicKey, privateKey] = await s.derive(sk);
    if (!equal(publicKey, pk) || !equal(privateKey, sk)) {
      throw new Error("Native derivation failed");
    }
  });

  // The signing probe does not depend on native verification.
  const hasSign = await supports(async () => {
    const sig = await subtle.sign({ name }, await privateKey(), msg);
    if (!sig.byteLength) throw new Error("Empty signature");
  });
  await expectNative(hasSign, async () => {
    const native = await s.sign(sk);
    try {
      if (!await js.verify(await native.sign(msg), msg)) {
        throw new Error("Invalid native signature");
      }
    } finally {
      native.destroy();
    }
  });

  const canImport = await supports(publicKey);

  const software = await s.sign(sk, {
    fallback: s.signing,
    forceFallback: true,
  });
  const plain = await software.sign(msg);
  software.destroy();
  if (!await verifier.verify(plain, msg)) {
    throw new Error("TypeScript signature rejected");
  }
  const hasVerify = canImport && await supports(async () => {
    if (
      !await subtle.verify(
        { name },
        await publicKey(),
        plain as Uint8Array<ArrayBuffer>,
        msg,
      )
    ) throw new Error("Unsupported verification");
  });
  await expectNative(hasVerify, async () => {
    const native = await s.verify(pk);
    if (
      !await native.verify(plain, msg) ||
      await native.verify(plain, msg.slice(1))
    ) throw new Error("Native verification failed");
  });
  // A valid signature must never yield false, even if Web Crypto silently
  // rejects every non-empty context. Deno always requires a fallback here.
  const hasContext = !("Deno" in globalThis) && canImport &&
    await supports(async () => {
      const params = { name, context };
      if (
        !await subtle.verify(
          params,
          await publicKey(),
          bound as Uint8Array<ArrayBuffer>,
          msg,
        )
      ) {
        throw new Error("Unsupported context verification");
      }
    });
  await expectNative(hasContext, async () => {
    const native = await s.verify(pk);
    if (await native.verify(bound, msg, { context }) !== true) {
      throw new Error(
        "Native verification rejected a valid contextual signature",
      );
    }
  });
}

export async function testServer(request: Request): Promise<Response> {
  const path = new URL(request.url).pathname;
  const suite = suites[path as keyof typeof suites];
  if (!suite) return new Response("ng: invalid path", { status: 404 });
  try {
    await check(suite);
    return new Response("ok");
  } catch (e) {
    return new Response("ng: " + String(e));
  }
}
