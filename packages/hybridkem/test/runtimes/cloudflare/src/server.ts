// The package built by dnt, which dnt.ts copies next to this file.
import {
  type CreateKemDecapsulator,
  type CreateKemEncapsulator,
  createMlKem1024P384Decapsulator,
  createMlKem1024P384Encapsulator,
  createMlKem768P256Decapsulator,
  createMlKem768P256Encapsulator,
  createMlKem768X25519Decapsulator,
  createMlKem768X25519Encapsulator,
  createP256Decapsulator,
  createP256Encapsulator,
  createP384Decapsulator,
  createP384Encapsulator,
  type CreateTraditionalDecapsulator,
  type CreateTraditionalEncapsulator,
  createX25519Decapsulator,
  createX25519Encapsulator,
  type DeriveKemKeyPair,
  deriveMlKem1024P384KeyPair,
  deriveMlKem768P256KeyPair,
  deriveMlKem768X25519KeyPair,
  deriveP256KeyPair,
  deriveP384KeyPair,
  type DeriveTraditionalKeyPair,
  deriveX25519KeyPair,
  generateMlKem1024P384KeyPair,
  generateMlKem768P256KeyPair,
  generateMlKem768X25519KeyPair,
  hybridKemDecap,
  type HybridKemDecapsulatorInterface,
  type HybridKemDecapsulatorOptions,
  hybridKemEncap,
  type HybridKemEncapsulatorInterface,
  type HybridKemEncapsulatorOptions,
  HybridKemError,
  hybridKemKeyGen,
  type HybridKemKeyGenOptions,
  x25519,
  type X25519Options,
} from "./hybridkem/mod.js";
// The post-quantum component, which is not a part of the package: the
// package of ML-KEM, built as this one is.
import {
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem1024KeyPair,
  deriveMlKem768KeyPair,
  mlKem1024Decap,
  mlKem1024Encap,
  mlKem1024KeyGen,
  mlKem768Decap,
  mlKem768Encap,
  mlKem768KeyGen,
  type MlKemDecapFallback,
  type MlKemDecapsulatorOptions,
  type MlKemEncapFallback,
  type MlKemEncapsulatorOptions,
  type MlKemKeyGenFallback,
  type MlKemKeyGenOptions,
} from "./mlkem/mod.js";

function isEqual(x: Uint8Array, y: Uint8Array): boolean {
  if (x.length !== y.length) {
    return false;
  }
  for (let i = 0; i < x.length; i++) {
    if (x[i] !== y[i]) {
      return false;
    }
  }
  return true;
}

function hex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += (bytes[i] | 256).toString(16).slice(1);
  }
  return s;
}

function fromHex(s: string): Uint8Array {
  const bytes = new Uint8Array(s.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  }
  return bytes;
}

// SHA-256 by the runtime, in hexadecimal.
async function sha256(bytes: Uint8Array): Promise<string> {
  return hex(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>),
    ),
  );
}

interface PostQuantum {
  derive: DeriveKemKeyPair<MlKemKeyGenOptions>;
  createEncapsulator: CreateKemEncapsulator<MlKemEncapsulatorOptions>;
  createDecapsulator: CreateKemDecapsulator<MlKemDecapsulatorOptions>;
  keyGen: MlKemKeyGenFallback;
  encap: MlKemEncapFallback;
  decap: MlKemDecapFallback;
}

interface Suite {
  pq: PostQuantum;
  // The functions of the hybrid KEM.
  generate: (
    opts?: HybridKemKeyGenOptions,
  ) => Promise<[Uint8Array, Uint8Array]>;
  derive: (
    seed: Uint8Array,
    opts?: HybridKemKeyGenOptions,
  ) => Promise<[Uint8Array, Uint8Array]>;
  createEncapsulator: (
    pk: Uint8Array,
    opts?: HybridKemEncapsulatorOptions,
  ) => Promise<HybridKemEncapsulatorInterface>;
  createDecapsulator: (
    sk: Uint8Array,
    opts?: HybridKemDecapsulatorOptions,
  ) => Promise<HybridKemDecapsulatorInterface>;
  // Those of its traditional component. ECDH takes no options, and is
  // given none.
  t: {
    derive: DeriveTraditionalKeyPair<X25519Options>;
    createEncapsulator: CreateTraditionalEncapsulator<X25519Options>;
    createDecapsulator: CreateTraditionalDecapsulator<X25519Options>;
  };
  pkSize: number;
  ctSize: number;
  randomnessSize: number;
  x25519Size?: number;
  pk: string;
  ct: string;
  ss: string;
}

interface Mode {
  what: string;
  // Whether every function is told to use its fallback only.
  force?: boolean;
  // Whether X25519 is given the one in TypeScript.
  x25519?: boolean;
}

interface Options {
  keyGen: HybridKemKeyGenOptions;
  encap: HybridKemEncapsulatorOptions;
  decap: HybridKemDecapsulatorOptions;
}

const ML_KEM_768: PostQuantum = {
  derive: deriveMlKem768KeyPair,
  createEncapsulator: createMlKem768Encapsulator,
  createDecapsulator: createMlKem768Decapsulator,
  keyGen: mlKem768KeyGen,
  encap: mlKem768Encap,
  decap: mlKem768Decap,
};
const ML_KEM_1024: PostQuantum = {
  derive: deriveMlKem1024KeyPair,
  createEncapsulator: createMlKem1024Encapsulator,
  createDecapsulator: createMlKem1024Decapsulator,
  keyGen: mlKem1024KeyGen,
  encap: mlKem1024Encap,
  decap: mlKem1024Decap,
};

// The hybrid KEMs, with the eighth test vector of each in
// draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B: the seed is 32 octets
// of 0x07, and the randomness is octets of 0x6b. `pk` and `ct` are SHA-256 of
// the public key and of the ciphertext, computed with another
// implementation, and `ss` is the shared secret.
const SUITES: Record<string, Suite> = {
  "MLKEM768-X25519": {
    pq: ML_KEM_768,
    generate: generateMlKem768X25519KeyPair,
    derive: deriveMlKem768X25519KeyPair,
    createEncapsulator: createMlKem768X25519Encapsulator,
    createDecapsulator: createMlKem768X25519Decapsulator,
    t: {
      derive: deriveX25519KeyPair,
      createEncapsulator: createX25519Encapsulator,
      createDecapsulator: createX25519Decapsulator,
    },
    pkSize: 1216,
    ctSize: 1120,
    randomnessSize: 64,
    // The X25519 part of a public key and of a ciphertext.
    x25519Size: 32,
    pk: "74943b4ecd441ec7f92d22c3fb377a29cd7fb96687efda8fae74ae2219a1c279",
    ct: "55b3619873d0c800e832fc9a7fd98f4d7c58d397748f3b22061b75632689e39b",
    ss: "eae6cff2b4d6971efa91c6333986693db4f5c46207af27ce6f5964c0eb4aef50",
  },
  "MLKEM768-P256": {
    pq: ML_KEM_768,
    generate: generateMlKem768P256KeyPair,
    derive: deriveMlKem768P256KeyPair,
    createEncapsulator: createMlKem768P256Encapsulator,
    createDecapsulator: createMlKem768P256Decapsulator,
    t: {
      derive: deriveP256KeyPair as DeriveTraditionalKeyPair<X25519Options>,
      createEncapsulator:
        createP256Encapsulator as CreateTraditionalEncapsulator<
          X25519Options
        >,
      createDecapsulator:
        createP256Decapsulator as CreateTraditionalDecapsulator<
          X25519Options
        >,
    },
    pkSize: 1249,
    ctSize: 1153,
    randomnessSize: 160,
    pk: "3e007f14c24b94d5908170a9c6978323db3c469f8d803fc0729b2ec61a8daccb",
    ct: "27e1484d79c0fc5b4cb199c86f23093f8a1dec19802c5021dcf8fd997b6021f6",
    ss: "5f8deab6c11f05ee208ba968d28917f8219ba2c0c30d41651c3382f4d56483c6",
  },
  "MLKEM1024-P384": {
    pq: ML_KEM_1024,
    generate: generateMlKem1024P384KeyPair,
    derive: deriveMlKem1024P384KeyPair,
    createEncapsulator: createMlKem1024P384Encapsulator,
    createDecapsulator: createMlKem1024P384Decapsulator,
    t: {
      derive: deriveP384KeyPair as DeriveTraditionalKeyPair<X25519Options>,
      createEncapsulator:
        createP384Encapsulator as CreateTraditionalEncapsulator<
          X25519Options
        >,
      createDecapsulator:
        createP384Decapsulator as CreateTraditionalDecapsulator<
          X25519Options
        >,
    },
    pkSize: 1665,
    ctSize: 1665,
    randomnessSize: 80,
    pk: "f7182fa70ff38f82bc48a28133949ce6888c79e636093437cc5dfb949e0df276",
    ct: "4f5c59bfa1c25e3d85a6f5e5814f3f4de04ff8b42acddb64eca279ce39cc18e9",
    ss: "0e5a2eb3ae0f3af82978e6a71b5e2a0830850af49d877a0deec5144061ce44f0",
  },
};

// u-coordinates of X25519, in little-endian order.
const X25519_PARTS = [
  // of low order, for which X25519 gives zero: 0, 1, the two points of
  // order 8, and p - 1, p and p + 1 for p = 2^255 - 19
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  // the first of them with the bit which is not of the u-coordinate
  "0000000000000000000000000000000000000000000000000000000000000080",
  // not canonical: p + 2 and p + 18, which are 2 and 18
  "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  // 9 and 2^255 - 1 with the bit which is not of the u-coordinate
  "0900000000000000000000000000000000000000000000000000000000000080",
  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  // canonical: 2 and p - 2
  "0200000000000000000000000000000000000000000000000000000000000000",
  "ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

// How the functions of a hybrid KEM are given their fallback, which is made
// of the components. Each component is given its own: ML-KEM the TypeScript
// implementation of its package, for the runtimes which have no ML-KEM.

// The traditional component is the one of the Web Cryptography API.
const COMPONENTS: Mode = { what: "the components" };
// X25519 in TypeScript where the runtime has none.
const X25519: Mode = { what: "the components, with x25519", x25519: true };
// Nothing of the Web Cryptography API which is in TypeScript: the hybrid KEM
// and ML-KEM, and X25519 where it is given. There is no ECDH in TypeScript.
const FORCED: Mode = { what: "forceFallback", force: true };
const JS: Mode = {
  what: "forceFallback, with x25519",
  force: true,
  x25519: true,
};

// What is tested for each path: a hybrid KEM, in each of the modes. The last
// one is what tells the others what they have to give.
const PATHS: Record<string, [string, Mode[]]> = {
  "/mlkem768-x25519": ["MLKEM768-X25519", [COMPONENTS, X25519, JS]],
  // For a runtime whose Web Cryptography API has no X25519.
  "/mlkem768-x25519/x25519": ["MLKEM768-X25519", [X25519, JS]],
  "/mlkem768-p256": ["MLKEM768-P256", [COMPONENTS, FORCED]],
  "/mlkem1024-p384": ["MLKEM1024-P384", [COMPONENTS, FORCED]],
};

// The options of the functions of a hybrid KEM in a mode.
function optionsOf(suite: Suite, mode: Mode): Options {
  const forceFallback = mode.force === true;
  const t = mode.x25519 === true
    ? { fallback: x25519, forceFallback }
    : undefined;
  return {
    keyGen: {
      fallback: hybridKemKeyGen(suite.pq.derive, suite.t.derive, {
        pq: { fallback: suite.pq.keyGen, forceFallback },
        t,
      }),
      forceFallback,
    },
    encap: {
      fallback: hybridKemEncap(
        suite.pq.createEncapsulator,
        suite.t.createEncapsulator,
        { pq: { fallback: suite.pq.encap, forceFallback }, t },
      ),
      forceFallback,
    },
    decap: {
      fallback: hybridKemDecap(
        suite.pq.createDecapsulator,
        suite.t.createDecapsulator,
        { pq: { fallback: suite.pq.decap, forceFallback }, t },
      ),
      forceFallback,
    },
  };
}

const UNAVAILABLE = "is not available: pass the option fallback";

// What the hybrid KEM of the runtime's Web Cryptography API does, asked
// directly and not through the package: each operation by itself, as a
// runtime may have one and not another.
async function probe(
  name: string,
  pk: Uint8Array,
  seed: Uint8Array,
  ct: Uint8Array,
): Promise<
  { encap: boolean; decap: boolean; keyGen: boolean; derive: boolean }
> {
  type Call = (...args: unknown[]) => Promise<unknown>;
  const subtle = crypto.subtle as unknown as Record<
    string,
    Call | undefined
  >;
  if (
    typeof subtle.encapsulateBits !== "function" ||
    typeof subtle.decapsulateBits !== "function"
  ) {
    return { encap: false, decap: false, keyGen: false, derive: false };
  }
  const call = (method: string, ...args: unknown[]) =>
    (subtle[method] as Call).apply(subtle, args);
  const alg = { name };
  const does = async (fn: () => Promise<unknown>) => {
    try {
      await fn();
      return true;
    } catch {
      return false;
    }
  };
  const importSeed = () =>
    call("importKey", "raw-seed", seed, alg, false, ["decapsulateBits"]);
  return {
    // create*Encapsulator() and encap()
    encap: await does(async () => {
      const pub = await call("importKey", "raw-public", pk, alg, false, [
        "encapsulateBits",
      ]);
      await call("encapsulateBits", alg, pub);
    }),
    // create*Decapsulator() and decap(), which takes any ciphertext which
    // the components take
    decap: await does(async () =>
      call("decapsulateBits", alg, await importSeed(), ct)
    ),
    // generate*KeyPair(): with the usage which the package asks for, or with
    // both, as a runtime which takes either can generate one
    keyGen: await does(async () => {
      let pair: { publicKey: unknown; privateKey: unknown };
      try {
        pair = (await call("generateKey", alg, true, [
          "decapsulateBits",
        ])) as typeof pair;
      } catch {
        pair = (await call("generateKey", alg, true, [
          "encapsulateBits",
          "decapsulateBits",
        ])) as typeof pair;
      }
      await call("exportKey", "raw-public", pair.publicKey);
      await call("exportKey", "raw-seed", pair.privateKey);
    }),
    // derive*KeyPair()
    derive: await does(async () => {
      const pub = await call("getPublicKey", await importSeed(), []);
      await call("exportKey", "raw-public", pub);
    }),
  };
}

async function mustReject(
  fn: () => Promise<unknown>,
  what: string,
): Promise<void> {
  try {
    await fn();
  } catch (e: unknown) {
    if (e instanceof HybridKemError && e.name === "HybridKemError") {
      return;
    }
    throw new Error(`${what} was rejected with another error: ${e}`);
  }
  throw new Error(`${what} was accepted.`);
}

async function testSuite(
  name: string,
  mode: Mode,
  others: Mode[],
): Promise<void> {
  const suite = SUITES[name];
  const opts = optionsOf(suite, mode);

  // the test vector: derive*KeyPair/encap with a seed/decap
  const seed = new Uint8Array(32).fill(0x07);
  const [vPk, vSk] = await suite.derive(seed, opts.keyGen);
  if (vPk.length !== suite.pkSize || await sha256(vPk) !== suite.pk) {
    throw new Error("The public key of the test vector mismatches.");
  }
  if (!isEqual(vSk, seed)) {
    throw new Error("The private key is not the seed.");
  }
  const vSender = await suite.createEncapsulator(vPk, opts.encap);
  if (vSender.alg !== name) {
    throw new Error("The name of the encapsulator is wrong.");
  }
  const [vCt, vSs] = await vSender.encap({
    seed: new Uint8Array(suite.randomnessSize).fill(0x6b),
  });
  if (vCt.length !== suite.ctSize || await sha256(vCt) !== suite.ct) {
    throw new Error("The ciphertext of the test vector mismatches.");
  }
  if (hex(vSs) !== suite.ss) {
    throw new Error("The shared secret of the test vector mismatches.");
  }
  const vRecipient = await suite.createDecapsulator(vSk, opts.decap);
  if (vRecipient.alg !== name) {
    throw new Error("The name of the decapsulator is wrong.");
  }
  if (hex(await vRecipient.decap(vCt)) !== suite.ss) {
    throw new Error("The decapsulated test vector mismatches.");
  }

  // generate*KeyPair/encap/decap
  const [pkR, skR] = await suite.generate(opts.keyGen);
  if (pkR.length !== suite.pkSize || skR.length !== 32) {
    throw new Error("The sizes of the generated key pair are wrong.");
  }
  const sender = await suite.createEncapsulator(pkR, opts.encap);
  const [ct, ssS] = await sender.encap();
  if (ct.length !== suite.ctSize || ssS.length !== 32) {
    throw new Error("The sizes of the ciphertext are wrong.");
  }
  const recipient = await suite.createDecapsulator(skR, opts.decap);
  if (!isEqual(await recipient.decap(ct), ssS)) {
    throw new Error("The two shared secrets mismatch.");
  }

  // the same keys in each of the other modes
  for (const other of others) {
    const o = optionsOf(suite, other);
    const [oPk, oSk] = await suite.derive(skR, o.keyGen);
    if (!isEqual(oPk, pkR) || !isEqual(oSk, skR)) {
      throw new Error(`The key pair mismatches with ${other.what}.`);
    }
    const oRecipient = await suite.createDecapsulator(skR, o.decap);
    if (!isEqual(await oRecipient.decap(ct), ssS)) {
      throw new Error(`The ciphertext mismatches with ${other.what}.`);
    }
    oRecipient.destroy();
    const [oCt, oSs] = await (await suite.createEncapsulator(pkR, o.encap))
      .encap();
    if (!isEqual(await recipient.decap(oCt), oSs)) {
      throw new Error(`The ciphertext with ${other.what} mismatches.`);
    }
  }

  // X25519 parts which RFC 7748 takes, and which the runtimes do not all
  // take: X25519 in TypeScript tells what they give
  if (suite.x25519Size !== undefined) {
    const js = optionsOf(suite, JS);
    const jsRecipient = await suite.createDecapsulator(skR, js.decap);
    const randomness = new Uint8Array(suite.randomnessSize).fill(0x6b);
    for (const part of X25519_PARTS) {
      const u = fromHex(part);
      const forged = ct.slice();
      forged.set(u, forged.length - u.length);
      if (
        !isEqual(await recipient.decap(forged), await jsRecipient.decap(forged))
      ) {
        throw new Error(`The ciphertext with ${part} mismatches.`);
      }
      const weak = pkR.slice();
      weak.set(u, weak.length - u.length);
      const weakSender = await suite.createEncapsulator(weak, opts.encap);
      const [wCt, wSs] = await weakSender.encap({ seed: randomness });
      const [jCt, jSs] = await (await suite.createEncapsulator(weak, js.encap))
        .encap({ seed: randomness });
      if (!isEqual(wCt, jCt) || !isEqual(wSs, jSs)) {
        throw new Error(`The public key with ${part} mismatches.`);
      }
      const [rCt, rSs] = await weakSender.encap();
      if (rCt.length !== suite.ctSize || rSs.length !== 32) {
        throw new Error(
          `The sizes with the public key with ${part} are wrong.`,
        );
      }
    }
    jsRecipient.destroy();
  }

  // what is not a key or a ciphertext
  await mustReject(
    () => suite.createEncapsulator(pkR.subarray(1), opts.encap),
    "A public key of another size",
  );
  await mustReject(
    () => suite.createDecapsulator(skR.subarray(1), opts.decap),
    "A private key of another size",
  );
  await mustReject(
    () => recipient.decap(ct.subarray(1)),
    "A ciphertext of another size",
  );

  // destroy
  vRecipient.destroy();
  recipient.destroy();
  await mustReject(() => recipient.decap(ct), "A destroyed decapsulator");
}

// Without a fallback: the hybrid KEM of the Web Cryptography API alone, which
// must do what the runtime does of it, and reject what it does not with a
// message which says so. `mode` is one which the runtime can do, and tells
// what the results have to be.
async function testNative(name: string, mode: Mode): Promise<void> {
  const suite = SUITES[name];
  const ref = optionsOf(suite, mode);
  const [pkR, skR] = await suite.generate(ref.keyGen);
  const [ct, ssS] = await (await suite.createEncapsulator(pkR, ref.encap))
    .encap();
  const refRecipient = await suite.createDecapsulator(skR, ref.decap);

  const has = await probe(name, pkR, skR, ct);
  const natives: [boolean, () => Promise<void>][] = [
    [has.encap, async () => {
      const nSender = await suite.createEncapsulator(pkR);
      const [nCt, nSs] = await nSender.encap();
      if (!isEqual(await refRecipient.decap(nCt), nSs)) {
        throw new Error("The ciphertext without a fallback mismatches.");
      }
      // The Web Cryptography API takes no randomness.
      await mustReject(
        () =>
          nSender.encap({
            seed: new Uint8Array(suite.randomnessSize).fill(0x6b),
          }),
        "A seed of encap without a fallback",
      );
    }],
    [has.decap, async () => {
      const nRecipient = await suite.createDecapsulator(skR);
      if (!isEqual(await nRecipient.decap(ct), ssS)) {
        throw new Error("The shared secret without a fallback mismatches.");
      }
      nRecipient.destroy();
      await mustReject(
        () => nRecipient.decap(ct),
        "A destroyed decapsulator without a fallback",
      );
    }],
    [has.keyGen, async () => {
      const [nPk, nSk] = await suite.generate();
      const [rPk] = await suite.derive(nSk, ref.keyGen);
      if (nSk.length !== 32 || !isEqual(nPk, rPk)) {
        throw new Error("The key pair without a fallback mismatches.");
      }
    }],
    [has.derive, async () => {
      const [dPk, dSk] = await suite.derive(skR);
      if (!isEqual(dPk, pkR) || !isEqual(dSk, skR)) {
        throw new Error("The derived key pair without a fallback mismatches.");
      }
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
      supported ||
      !(failure instanceof HybridKemError) ||
      !failure.message.includes(UNAVAILABLE)
    ) {
      throw failure;
    }
  }
  refRecipient.destroy();
}

export async function testServer(request: Request): Promise<Response> {
  const url = new URL(request.url);

  const path = PATHS[url.pathname];
  if (path === undefined) {
    return new Response("ng: invalid path", { status: 404 });
  }
  const [name, modes] = path;
  for (const mode of modes) {
    try {
      await testSuite(name, mode, modes);
    } catch (e: unknown) {
      return new Response(`ng: ${mode.what}: ${(e as Error).message}`);
    }
  }
  try {
    await testNative(name, modes[modes.length - 1]);
  } catch (e: unknown) {
    return new Response(`ng: no fallback: ${(e as Error).message}`);
  }
  return new Response("ok");
}
