import * as m from "./slhdsa/mod.js";

const suites = {
  "/shake128s": {
    generate: m.generateSlhDsaShake128sKeyPair,
    derive: m.deriveSlhDsaShake128sKeyPair,
    sign: m.createSlhDsaShake128sSigner,
    verify: m.createSlhDsaShake128sVerifier,
    keyGen: m.slhDsaShake128sKeyGen,
    signing: m.slhDsaShake128sSign,
    verification: m.slhDsaShake128sVerify,
  },
  "/shake128f": {
    generate: m.generateSlhDsaShake128fKeyPair,
    derive: m.deriveSlhDsaShake128fKeyPair,
    sign: m.createSlhDsaShake128fSigner,
    verify: m.createSlhDsaShake128fVerifier,
    keyGen: m.slhDsaShake128fKeyGen,
    signing: m.slhDsaShake128fSign,
    verification: m.slhDsaShake128fVerify,
  },
  "/shake192s": {
    generate: m.generateSlhDsaShake192sKeyPair,
    derive: m.deriveSlhDsaShake192sKeyPair,
    sign: m.createSlhDsaShake192sSigner,
    verify: m.createSlhDsaShake192sVerifier,
    keyGen: m.slhDsaShake192sKeyGen,
    signing: m.slhDsaShake192sSign,
    verification: m.slhDsaShake192sVerify,
  },
  "/shake192f": {
    generate: m.generateSlhDsaShake192fKeyPair,
    derive: m.deriveSlhDsaShake192fKeyPair,
    sign: m.createSlhDsaShake192fSigner,
    verify: m.createSlhDsaShake192fVerifier,
    keyGen: m.slhDsaShake192fKeyGen,
    signing: m.slhDsaShake192fSign,
    verification: m.slhDsaShake192fVerify,
  },
  "/shake256s": {
    generate: m.generateSlhDsaShake256sKeyPair,
    derive: m.deriveSlhDsaShake256sKeyPair,
    sign: m.createSlhDsaShake256sSigner,
    verify: m.createSlhDsaShake256sVerifier,
    keyGen: m.slhDsaShake256sKeyGen,
    signing: m.slhDsaShake256sSign,
    verification: m.slhDsaShake256sVerify,
  },
  "/shake256f": {
    generate: m.generateSlhDsaShake256fKeyPair,
    derive: m.deriveSlhDsaShake256fKeyPair,
    sign: m.createSlhDsaShake256fSigner,
    verify: m.createSlhDsaShake256fVerifier,
    keyGen: m.slhDsaShake256fKeyGen,
    signing: m.slhDsaShake256fSign,
    verification: m.slhDsaShake256fVerify,
  },
  "/sha2128s": {
    generate: m.generateSlhDsaSha2128sKeyPair,
    derive: m.deriveSlhDsaSha2128sKeyPair,
    sign: m.createSlhDsaSha2128sSigner,
    verify: m.createSlhDsaSha2128sVerifier,
    keyGen: m.slhDsaSha2128sKeyGen,
    signing: m.slhDsaSha2128sSign,
    verification: m.slhDsaSha2128sVerify,
  },
  "/sha2128f": {
    generate: m.generateSlhDsaSha2128fKeyPair,
    derive: m.deriveSlhDsaSha2128fKeyPair,
    sign: m.createSlhDsaSha2128fSigner,
    verify: m.createSlhDsaSha2128fVerifier,
    keyGen: m.slhDsaSha2128fKeyGen,
    signing: m.slhDsaSha2128fSign,
    verification: m.slhDsaSha2128fVerify,
  },
  "/sha2192s": {
    generate: m.generateSlhDsaSha2192sKeyPair,
    derive: m.deriveSlhDsaSha2192sKeyPair,
    sign: m.createSlhDsaSha2192sSigner,
    verify: m.createSlhDsaSha2192sVerifier,
    keyGen: m.slhDsaSha2192sKeyGen,
    signing: m.slhDsaSha2192sSign,
    verification: m.slhDsaSha2192sVerify,
  },
  "/sha2192f": {
    generate: m.generateSlhDsaSha2192fKeyPair,
    derive: m.deriveSlhDsaSha2192fKeyPair,
    sign: m.createSlhDsaSha2192fSigner,
    verify: m.createSlhDsaSha2192fVerifier,
    keyGen: m.slhDsaSha2192fKeyGen,
    signing: m.slhDsaSha2192fSign,
    verification: m.slhDsaSha2192fVerify,
  },
  "/sha2256s": {
    generate: m.generateSlhDsaSha2256sKeyPair,
    derive: m.deriveSlhDsaSha2256sKeyPair,
    sign: m.createSlhDsaSha2256sSigner,
    verify: m.createSlhDsaSha2256sVerifier,
    keyGen: m.slhDsaSha2256sKeyGen,
    signing: m.slhDsaSha2256sSign,
    verification: m.slhDsaSha2256sVerify,
  },
  "/sha2256f": {
    generate: m.generateSlhDsaSha2256fKeyPair,
    derive: m.deriveSlhDsaSha2256fKeyPair,
    sign: m.createSlhDsaSha2256fSigner,
    verify: m.createSlhDsaSha2256fVerifier,
    keyGen: m.slhDsaSha2256fKeyGen,
    signing: m.slhDsaSha2256fSign,
    verification: m.slhDsaSha2256fVerify,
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
    s.derive(key.slice(0, key.length * 3 / 4));
  const [derived, secret] = await derive(sk);
  if (!equal(derived, pk) || !equal(secret, sk)) {
    throw new Error("Key derivation failed");
  }

  const subtle = crypto.subtle;
  const privateKey = () =>
    subtle.importKey(
      "raw-private" as "raw",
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
      await subtle.exportKey("raw-private" as "raw", pair.privateKey);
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

  // Native-only SLH-DSA checks its first signature with the public key.
  const hasSign = await supports(async () => {
    const sig = await subtle.sign({ name }, await privateKey(), msg);
    if (!await subtle.verify({ name }, await publicKey(), sig, msg)) {
      throw new Error("First signature rejected");
    }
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

  // Avoid a second expensive SLH-DSA signature when public-key import is unavailable.
  const canImport = await supports(publicKey);
  let plain = bound;
  if (canImport) {
    const software = await s.sign(sk, {
      fallback: s.signing,
      forceFallback: true,
    });
    plain = await software.sign(msg);
    software.destroy();
    if (!await verifier.verify(plain, msg)) {
      throw new Error("TypeScript signature rejected");
    }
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
