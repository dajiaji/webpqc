// The package built by dnt, which dnt.ts copies next to this file.
import {
  createFnDsa1024Signer,
  createFnDsa1024Verifier,
  createFnDsa512Signer,
  createFnDsa512Verifier,
  deriveFnDsa1024KeyPair,
  deriveFnDsa512KeyPair,
  fnDsa1024KeyGen,
  fnDsa1024Sign,
  fnDsa1024Verify,
  fnDsa512KeyGen,
  fnDsa512Sign,
  fnDsa512Verify,
  generateFnDsa1024KeyPair,
  generateFnDsa512KeyPair,
} from "./fndsa/mod.js";

function compare(x: Uint8Array, y: Uint8Array): boolean {
  if (x.length != y.length) {
    return false;
  }
  const v = new Uint8Array([0]);
  for (let i = 0; i < x.length; i++) {
    v[0] |= x[i] ^ y[i];
  }
  const z = new Uint8Array([0]);
  z[0] = ~(v[0] ^ z[0]);
  z[0] &= z[0] >> 4;
  z[0] &= z[0] >> 2;
  z[0] &= z[0] >> 1;
  return z[0] === 1 ? true : false;
}

const [fnDsa512, fnDsa1024] = [
  {
    keygen: fnDsa512KeyGen,
    sign: fnDsa512Sign,
    verify: fnDsa512Verify,
    generateKeyPair: generateFnDsa512KeyPair,
    deriveKeyPair: deriveFnDsa512KeyPair,
    createSigner: createFnDsa512Signer,
    createVerifier: createFnDsa512Verifier,
  },
  {
    keygen: fnDsa1024KeyGen,
    sign: fnDsa1024Sign,
    verify: fnDsa1024Verify,
    generateKeyPair: generateFnDsa1024KeyPair,
    deriveKeyPair: deriveFnDsa1024KeyPair,
    createSigner: createFnDsa1024Signer,
    createVerifier: createFnDsa1024Verifier,
  },
];

const SUITES = {
  "/fndsa512": fnDsa512,
  "/fndsa1024": fnDsa1024,
};

export async function testServer(request: Request): Promise<Response> {
  const url = new URL(request.url);

  const suite = SUITES[url.pathname as keyof typeof SUITES];
  if (suite === undefined) {
    return new Response("ng: invalid path", { status: 404 });
  }
  try {
    // There is no native implementation yet.
    let unavailable = false;
    try {
      await suite.generateKeyPair();
    } catch (e) {
      unavailable = e instanceof Error && e.message.includes("not available");
    }
    if (!unavailable) {
      throw new Error("Expected native-only key generation to reject");
    }

    // generateKeyPair/sign/verify
    const [pk, sk] = await suite.generateKeyPair({ fallback: suite.keygen });
    const signer = await suite.createSigner(sk, { fallback: suite.sign });
    const msg = new TextEncoder().encode("hello world");
    const sig = await signer.sign(msg);
    const verifier = await suite.createVerifier(pk, { fallback: suite.verify });
    if (!(await verifier.verify(sig, msg))) {
      throw new Error("The signature was rejected.");
    }
    if (await verifier.verify(sig, new TextEncoder().encode("hello world!"))) {
      throw new Error("The signature was accepted for another message.");
    }

    // deriveKeyPair
    const seed = new Uint8Array(48);
    crypto.getRandomValues(seed);
    const [dPk, dSk] = await suite.deriveKeyPair(seed, {
      fallback: suite.keygen,
    });
    const [dPk2, dSk2] = await suite.deriveKeyPair(seed, {
      fallback: suite.keygen,
    });
    if (!compare(dPk, dPk2) || !compare(dSk, dSk2)) {
      throw new Error("The two derived keypairs mismatch.");
    }
    const dSigner = await suite.createSigner(dSk, { fallback: suite.sign });
    const dVerifier = await suite.createVerifier(dPk, {
      fallback: suite.verify,
    });
    if (!(await dVerifier.verify(await dSigner.sign(msg), msg))) {
      throw new Error("The signature by the derived private key was rejected.");
    }
    if (await dVerifier.verify(sig, msg)) {
      throw new Error("The signature was accepted for another key.");
    }
    dSigner.destroy();

    // The supplied and forced fallbacks interoperate.
    const jsSigner = await suite.createSigner(sk, {
      fallback: suite.sign,
      forceFallback: true,
    });
    const jsVerifier = await suite.createVerifier(pk, {
      fallback: suite.verify,
      forceFallback: true,
    });
    if (!(await jsVerifier.verify(await signer.sign(msg), msg))) {
      throw new Error("The forced verifier rejected the signature.");
    }
    if (!(await verifier.verify(await jsSigner.sign(msg), msg))) {
      throw new Error(
        "The verifier rejected the signature from the forced signer.",
      );
    }
    jsSigner.destroy();

    // destroy
    signer.destroy();
    let destroyed = false;
    try {
      await signer.sign(msg);
    } catch (_e) {
      destroyed = true;
    }
    if (!destroyed) {
      throw new Error("The destroyed signer signed a message.");
    }
  } catch (e) {
    return new Response("ng: " + (e as Error).message);
  }
  return new Response("ok");
}
