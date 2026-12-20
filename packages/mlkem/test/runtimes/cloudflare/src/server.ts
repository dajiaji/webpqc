// The package built by dnt, which dnt.ts copies next to this file.
import {
  createMlKem1024,
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  createMlKem512,
  createMlKem512Decapsulator,
  createMlKem512Encapsulator,
  createMlKem768,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem1024KeyPair,
  deriveMlKem512KeyPair,
  deriveMlKem768KeyPair,
  expandMlKem1024PrivateKey,
  expandMlKem512PrivateKey,
  expandMlKem768PrivateKey,
  generateMlKem1024Decapsulator,
  generateMlKem1024KeyPair,
  generateMlKem512Decapsulator,
  generateMlKem512KeyPair,
  generateMlKem768Decapsulator,
  generateMlKem768KeyPair,
  mlKem1024Decap,
  mlKem1024Encap,
  mlKem1024KeyGen,
  mlKem512Decap,
  mlKem512Encap,
  mlKem512KeyGen,
  mlKem768Decap,
  mlKem768Encap,
  mlKem768KeyGen,
  type MlKemDecapFallback,
  type MlKemDecapsulatorInterface,
  type MlKemDecapsulatorOptions,
  type MlKemEncapFallback,
  type MlKemEncapsulatorInterface,
  type MlKemEncapsulatorOptions,
  type MlKemInterface,
  type MlKemKeyGenFallback,
  type MlKemKeyGenOptions,
} from "./mlkem/mod.js";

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

/** The functions of a parameter set, as the package exports them. */
interface Raw {
  generateKeyPair(
    opts?: MlKemKeyGenOptions,
  ): Promise<[Uint8Array, Uint8Array]>;
  deriveKeyPair(
    seed: Uint8Array,
    opts?: MlKemKeyGenOptions,
  ): Promise<[Uint8Array, Uint8Array]>;
  expandPrivateKey(seed: Uint8Array): Promise<Uint8Array>;
  createEncapsulator(
    pk: Uint8Array,
    opts?: MlKemEncapsulatorOptions,
  ): Promise<MlKemEncapsulatorInterface>;
  createDecapsulator(
    sk: Uint8Array,
    opts?: MlKemDecapsulatorOptions,
  ): Promise<MlKemDecapsulatorInterface>;
  generateDecapsulator(
    opts?: MlKemDecapsulatorOptions,
  ): Promise<[Uint8Array, MlKemDecapsulatorInterface]>;
  createLegacy(): Promise<MlKemInterface>;
  keyGen: MlKemKeyGenFallback;
  encap: MlKemEncapFallback;
  decap: MlKemDecapFallback;
}

/**
 * The functions with their fallback, which is how they run on every runtime:
 * `force` is the option forceFallback.
 */
interface Suite {
  generateKeyPair(force?: boolean): Promise<[Uint8Array, Uint8Array]>;
  deriveKeyPair(
    seed: Uint8Array,
    force?: boolean,
  ): Promise<[Uint8Array, Uint8Array]>;
  expandPrivateKey(seed: Uint8Array): Promise<Uint8Array>;
  createEncapsulator(
    pk: Uint8Array,
    force?: boolean,
  ): Promise<MlKemEncapsulatorInterface>;
  createDecapsulator(
    sk: Uint8Array,
    force?: boolean,
  ): Promise<MlKemDecapsulatorInterface>;
  generateDecapsulator(
    force?: boolean,
  ): Promise<[Uint8Array, MlKemDecapsulatorInterface]>;
  createLegacy(): Promise<MlKemInterface>;
}

function suiteOf(raw: Raw): Suite {
  const opts = <F>(fallback: F, forceFallback?: boolean) => ({
    fallback,
    forceFallback,
  });
  return {
    generateKeyPair: (force) => raw.generateKeyPair(opts(raw.keyGen, force)),
    deriveKeyPair: (seed, force) =>
      raw.deriveKeyPair(seed, opts(raw.keyGen, force)),
    expandPrivateKey: raw.expandPrivateKey,
    createEncapsulator: (pk, force) =>
      raw.createEncapsulator(pk, opts(raw.encap, force)),
    createDecapsulator: (sk, force) =>
      raw.createDecapsulator(sk, opts(raw.decap, force)),
    generateDecapsulator: (force) =>
      raw.generateDecapsulator(opts(raw.decap, force)),
    createLegacy: raw.createLegacy,
  };
}

const UNAVAILABLE = "is not available: pass the option fallback";

type Operation = "encap" | "decap" | "keyGen" | "derive" | "generate";

// What the runtime's Web Cryptography API does of a parameter set, which is
// found without the package, and each operation by itself: a runtime may have
// one and lack another. The functions without a fallback must do what it
// does, and reject what it does not: a failure of theirs where the runtime has
// the operation is not taken for a runtime which lacks it.
async function probe(
  name: string,
  pk: Uint8Array,
  seed: Uint8Array,
  ct: Uint8Array,
): Promise<Record<Operation, boolean>> {
  // not in the type definitions yet
  type Call = (...args: unknown[]) => Promise<unknown>;
  type Pair = { publicKey: unknown; privateKey: unknown };
  const subtle = crypto.subtle as unknown as Record<
    | "importKey"
    | "exportKey"
    | "generateKey"
    | "getPublicKey"
    | "encapsulateBits"
    | "decapsulateBits",
    Call
  >;
  if (
    typeof subtle.encapsulateBits !== "function" ||
    typeof subtle.decapsulateBits !== "function"
  ) {
    return {
      encap: false,
      decap: false,
      keyGen: false,
      derive: false,
      generate: false,
    };
  }
  const alg = { name };
  const does = async (fn: () => Promise<unknown>): Promise<boolean> => {
    try {
      await fn();
      return true;
    } catch {
      return false;
    }
  };
  const importSeed = () =>
    subtle.importKey("raw-seed", seed, alg, false, ["decapsulateBits"]);
  // A key pair is generated with the usage which the package asks for, or
  // with both: a runtime which takes either can generate one.
  const generates = async (
    extractable: boolean,
    use: (pair: Pair) => Promise<unknown>,
  ): Promise<boolean> => {
    for (
      const usages of [
        ["decapsulateBits"],
        ["encapsulateBits", "decapsulateBits"],
      ]
    ) {
      const generated = await does(async () =>
        use(await subtle.generateKey(alg, extractable, usages) as Pair)
      );
      if (generated) return true;
    }
    return false;
  };
  return {
    // createEncapsulator() and encap()
    encap: await does(async () => {
      const pub = await subtle.importKey("raw-public", pk, alg, false, [
        "encapsulateBits",
      ]);
      await subtle.encapsulateBits(alg, pub);
    }),
    // createDecapsulator() and decap(), which takes any ciphertext of the
    // size
    decap: await does(async () =>
      subtle.decapsulateBits(alg, await importSeed(), ct)
    ),
    // generateKeyPair()
    keyGen: await generates(true, async (pair) => {
      await subtle.exportKey("raw-public", pair.publicKey);
      await subtle.exportKey("raw-seed", pair.privateKey);
    }),
    // deriveKeyPair()
    derive: await does(async () => {
      const pub = await subtle.getPublicKey(await importSeed(), []);
      await subtle.exportKey("raw-public", pub);
    }),
    // generateDecapsulator() and decap() of what it returns
    generate: await generates(false, async (pair) => {
      await subtle.exportKey("raw-public", pair.publicKey);
      await subtle.decapsulateBits(alg, pair.privateKey, ct);
    }),
  };
}

const SUITES: Record<string, Raw> = {
  "/mlkem512": {
    generateKeyPair: generateMlKem512KeyPair,
    deriveKeyPair: deriveMlKem512KeyPair,
    expandPrivateKey: expandMlKem512PrivateKey,
    createEncapsulator: createMlKem512Encapsulator,
    createDecapsulator: createMlKem512Decapsulator,
    generateDecapsulator: generateMlKem512Decapsulator,
    createLegacy: createMlKem512,
    keyGen: mlKem512KeyGen,
    encap: mlKem512Encap,
    decap: mlKem512Decap,
  },
  "/mlkem768": {
    generateKeyPair: generateMlKem768KeyPair,
    deriveKeyPair: deriveMlKem768KeyPair,
    expandPrivateKey: expandMlKem768PrivateKey,
    createEncapsulator: createMlKem768Encapsulator,
    createDecapsulator: createMlKem768Decapsulator,
    generateDecapsulator: generateMlKem768Decapsulator,
    createLegacy: createMlKem768,
    keyGen: mlKem768KeyGen,
    encap: mlKem768Encap,
    decap: mlKem768Decap,
  },
  "/mlkem1024": {
    generateKeyPair: generateMlKem1024KeyPair,
    deriveKeyPair: deriveMlKem1024KeyPair,
    expandPrivateKey: expandMlKem1024PrivateKey,
    createEncapsulator: createMlKem1024Encapsulator,
    createDecapsulator: createMlKem1024Decapsulator,
    generateDecapsulator: generateMlKem1024Decapsulator,
    createLegacy: createMlKem1024,
    keyGen: mlKem1024KeyGen,
    encap: mlKem1024Encap,
    decap: mlKem1024Decap,
  },
};

export async function testServer(request: Request): Promise<Response> {
  const url = new URL(request.url);

  const raw = SUITES[url.pathname];
  if (raw === undefined) {
    return new Response("ng: invalid path", { status: 404 });
  }
  const suite = suiteOf(raw);
  try {
    // generateKeyPair/encap/decap
    const [pkR, skR] = await suite.generateKeyPair();
    const sender = await suite.createEncapsulator(pkR);
    const [ct, ssS] = await sender.encap();
    const recipient = await suite.createDecapsulator(skR);
    const ssR = await recipient.decap(ct);
    if (!compare(ssS, ssR)) {
      throw new Error("The two shared secrets mismatch.");
    }

    // deriveKeyPair
    const seed = new Uint8Array(64);
    crypto.getRandomValues(seed);
    const [dPkR, dSkR] = await suite.deriveKeyPair(seed);
    const [dPkR2, dSkR2] = await suite.deriveKeyPair(seed);
    if (
      !compare(dPkR, dPkR2) || !compare(dSkR, dSkR2) || !compare(dSkR, seed)
    ) {
      throw new Error("The two derived keypairs mismatch.");
    }

    // a decapsulator created from a private key in the expanded form
    const expanded = await suite.expandPrivateKey(skR);
    const eRecipient = await suite.createDecapsulator(expanded);
    if (!compare(await eRecipient.decap(ct), ssS)) {
      throw new Error(
        "The shared secret by the expanded private key mismatches.",
      );
    }
    eRecipient.destroy();

    // native, where the runtime has it, and forceFallback interoperate
    const jsSender = await suite.createEncapsulator(pkR, true);
    const jsRecipient = await suite.createDecapsulator(skR, true);
    if (!compare(await jsRecipient.decap(ct), ssS)) {
      throw new Error("The default ciphertext mismatches without native.");
    }
    const [jsCt, jsSs] = await jsSender.encap();
    if (!compare(await recipient.decap(jsCt), jsSs)) {
      throw new Error("The ciphertext without native mismatches.");
    }

    // without a fallback: the Web Cryptography API alone, which must do
    // what the runtime does of the parameter set, and reject what it does not
    // with a message which says so
    const has = await probe(raw.keyGen.alg, pkR, skR, ct);
    const natives: [boolean, () => Promise<void>][] = [
      [has.encap, async (): Promise<void> => {
        const nSender = await raw.createEncapsulator(pkR);
        const [nCt, nSs] = await nSender.encap();
        if (!compare(await jsRecipient.decap(nCt), nSs)) {
          throw new Error("The ciphertext without a fallback mismatches.");
        }
      }],
      [has.decap, async (): Promise<void> => {
        const nRecipient = await raw.createDecapsulator(skR);
        if (!compare(await nRecipient.decap(ct), ssS)) {
          throw new Error("The shared secret without a fallback mismatches.");
        }
        nRecipient.destroy();
      }],
      [has.keyGen, async (): Promise<void> => {
        const [nPk, nSk] = await raw.generateKeyPair();
        const [jPk] = await suite.deriveKeyPair(nSk, true);
        if (nSk.length !== 64 || !compare(nPk, jPk)) {
          throw new Error("The key pair without a fallback mismatches.");
        }
      }],
      [has.derive, async (): Promise<void> => {
        const [dPk, dSk] = await raw.deriveKeyPair(skR);
        if (!compare(dPk, pkR) || !compare(dSk, skR)) {
          throw new Error(
            "The derived key pair without a fallback mismatches.",
          );
        }
      }],
      [has.generate, async (): Promise<void> => {
        const [nPk, nRecipient] = await raw.generateDecapsulator();
        const [nCt, nSs] = await (await suite.createEncapsulator(nPk, true))
          .encap();
        if (!compare(await nRecipient.decap(nCt), nSs)) {
          throw new Error(
            "The generated decapsulator without a fallback mismatches.",
          );
        }
        nRecipient.destroy();
      }],
    ];
    for (const [supported, native] of natives) {
      let failure: unknown;
      try {
        await native();
      } catch (e: unknown) {
        failure = e ?? new Error("rejected");
      }
      if (failure === undefined) {
        if (!supported) {
          throw new Error(
            "A function without a fallback did what the runtime does not.",
          );
        }
      } else if (
        supported || !(failure as Error).message?.includes(UNAVAILABLE)
      ) {
        throw failure;
      }
    }
    jsRecipient.destroy();

    // a decapsulator with a key pair which it generated
    const [gPkR, gRecipient] = await suite.generateDecapsulator();
    const [gCt, gSs] = await (await suite.createEncapsulator(gPkR)).encap();
    if (!compare(await gRecipient.decap(gCt), gSs)) {
      throw new Error(
        "The shared secret by the generated decapsulator mismatches.",
      );
    }
    gRecipient.destroy();

    // the deprecated API, which takes the keys in every call

    const legacy = await suite.createLegacy();

    const [lPk, lSk] = legacy.generateKeyPair();

    const [lCt, lSs] = legacy.encap(lPk);

    const lRecipient = await suite.createDecapsulator(lSk);

    if (
      !compare(legacy.decap(lCt, lSk), lSs) ||
      !compare(legacy.decap(ct, expanded), ssS) ||
      !compare(await lRecipient.decap(lCt), lSs)
    ) {
      throw new Error("The deprecated API mismatches.");
    }

    lRecipient.destroy();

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
