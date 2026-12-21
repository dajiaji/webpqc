// The package built by dnt, which dnt.ts copies next to this file.
import {
  createHqc1Decapsulator,
  createHqc1Encapsulator,
  createHqc3Decapsulator,
  createHqc3Encapsulator,
  createHqc5Decapsulator,
  createHqc5Encapsulator,
  deriveHqc1KeyPair,
  deriveHqc3KeyPair,
  deriveHqc5KeyPair,
  generateHqc1Decapsulator,
  generateHqc1KeyPair,
  generateHqc3Decapsulator,
  generateHqc3KeyPair,
  generateHqc5Decapsulator,
  generateHqc5KeyPair,
  hqc1Decap,
  hqc1Encap,
  hqc1KeyGen,
  hqc3Decap,
  hqc3Encap,
  hqc3KeyGen,
  hqc5Decap,
  hqc5Encap,
  hqc5KeyGen,
} from "./hqc/mod.js";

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

const SUITES = {
  "/hqc1": {
    keygen: hqc1KeyGen,
    encap: hqc1Encap,
    decap: hqc1Decap,
    generateKeyPair: generateHqc1KeyPair,
    deriveKeyPair: deriveHqc1KeyPair,
    createEncapsulator: createHqc1Encapsulator,
    createDecapsulator: createHqc1Decapsulator,
    generateDecapsulator: generateHqc1Decapsulator,
  },
  "/hqc3": {
    keygen: hqc3KeyGen,
    encap: hqc3Encap,
    decap: hqc3Decap,
    generateKeyPair: generateHqc3KeyPair,
    deriveKeyPair: deriveHqc3KeyPair,
    createEncapsulator: createHqc3Encapsulator,
    createDecapsulator: createHqc3Decapsulator,
    generateDecapsulator: generateHqc3Decapsulator,
  },
  "/hqc5": {
    keygen: hqc5KeyGen,
    encap: hqc5Encap,
    decap: hqc5Decap,
    generateKeyPair: generateHqc5KeyPair,
    deriveKeyPair: deriveHqc5KeyPair,
    createEncapsulator: createHqc5Encapsulator,
    createDecapsulator: createHqc5Decapsulator,
    generateDecapsulator: generateHqc5Decapsulator,
  },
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

    // generateKeyPair/encap/decap
    const [pkR, skR] = await suite.generateKeyPair({ fallback: suite.keygen });
    const sender = await suite.createEncapsulator(pkR, {
      fallback: suite.encap,
    });
    const [ct, ssS] = await sender.encap();
    const recipient = await suite.createDecapsulator(skR, {
      fallback: suite.decap,
    });
    const ssR = await recipient.decap(ct);
    if (!compare(ssS, ssR)) {
      throw new Error("The two shared secrets mismatch.");
    }

    // deriveKeyPair
    const seed = new Uint8Array(32);
    crypto.getRandomValues(seed);
    const [dPkR, dSkR] = await suite.deriveKeyPair(seed, {
      fallback: suite.keygen,
    });
    const [dPkR2, dSkR2] = await suite.deriveKeyPair(seed, {
      fallback: suite.keygen,
    });
    if (
      !compare(dPkR, dPkR2) || !compare(dSkR, dSkR2) || !compare(dSkR, seed)
    ) {
      throw new Error("The two derived keypairs mismatch.");
    }
    const [dCt, dSsS] =
      await (await suite.createEncapsulator(dPkR, { fallback: suite.encap }))
        .encap();
    const dRecipient = await suite.createDecapsulator(dSkR, {
      fallback: suite.decap,
    });
    if (!compare(await dRecipient.decap(dCt), dSsS)) {
      throw new Error(
        "The two shared secrets mismatch for the derived keypair.",
      );
    }
    dRecipient.destroy();

    // Exercise forceFallback with the same keys.
    const jsSender = await suite.createEncapsulator(pkR, {
      fallback: suite.encap,
      forceFallback: true,
    });
    const jsRecipient = await suite.createDecapsulator(skR, {
      fallback: suite.decap,
      forceFallback: true,
    });
    if (!compare(await jsRecipient.decap(ct), ssS)) {
      throw new Error(
        "The forced decapsulator returned a different shared secret.",
      );
    }
    const [jsCt, jsSs] = await jsSender.encap();
    if (!compare(await recipient.decap(jsCt), jsSs)) {
      throw new Error(
        "The forced encapsulator returned a different shared secret.",
      );
    }
    jsRecipient.destroy();

    // a decapsulator with a key pair which it generated
    const [gPkR, gRecipient] = await suite.generateDecapsulator({
      fallback: suite.decap,
    });
    const [gCt, gSs] =
      await (await suite.createEncapsulator(gPkR, { fallback: suite.encap }))
        .encap();
    if (!compare(await gRecipient.decap(gCt), gSs)) {
      throw new Error(
        "The shared secret by the generated decapsulator mismatches.",
      );
    }
    gRecipient.destroy();

    // destroy
    recipient.destroy();
    let destroyed = false;
    try {
      await recipient.decap(ct);
    } catch (_e) {
      destroyed = true;
    }
    if (!destroyed) {
      throw new Error("The destroyed decapsulator decapsulated a ciphertext.");
    }
  } catch (e: unknown) {
    return new Response("ng: " + (e as Error).message);
  }
  return new Response("ok");
}
