import {
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
  slh_dsa_shake_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_192f,
  slh_dsa_shake_192s,
  slh_dsa_shake_256f,
  slh_dsa_shake_256s,
} from "@noble/post-quantum/slh-dsa.js";
import {
  createSlhDsaSha2128fSigner,
  createSlhDsaSha2128fVerifier,
  createSlhDsaSha2128sSigner,
  createSlhDsaSha2128sVerifier,
  createSlhDsaSha2192fSigner,
  createSlhDsaSha2192fVerifier,
  createSlhDsaSha2192sSigner,
  createSlhDsaSha2192sVerifier,
  createSlhDsaSha2256fSigner,
  createSlhDsaSha2256fVerifier,
  createSlhDsaSha2256sSigner,
  createSlhDsaSha2256sVerifier,
  createSlhDsaShake128fSigner,
  createSlhDsaShake128fVerifier,
  createSlhDsaShake128sSigner,
  createSlhDsaShake128sVerifier,
  createSlhDsaShake192fSigner,
  createSlhDsaShake192fVerifier,
  createSlhDsaShake192sSigner,
  createSlhDsaShake192sVerifier,
  createSlhDsaShake256fSigner,
  createSlhDsaShake256fVerifier,
  createSlhDsaShake256sSigner,
  createSlhDsaShake256sVerifier,
  deriveSlhDsaSha2128fKeyPair,
  deriveSlhDsaSha2128sKeyPair,
  deriveSlhDsaSha2192fKeyPair,
  deriveSlhDsaSha2192sKeyPair,
  deriveSlhDsaSha2256fKeyPair,
  deriveSlhDsaSha2256sKeyPair,
  deriveSlhDsaShake128fKeyPair,
  deriveSlhDsaShake128sKeyPair,
  deriveSlhDsaShake192fKeyPair,
  deriveSlhDsaShake192sKeyPair,
  deriveSlhDsaShake256fKeyPair,
  deriveSlhDsaShake256sKeyPair,
  slhDsaSha2128fSign,
  slhDsaSha2128fVerify,
  slhDsaSha2128sSign,
  slhDsaSha2128sVerify,
  slhDsaSha2192fSign,
  slhDsaSha2192fVerify,
  slhDsaSha2192sSign,
  slhDsaSha2192sVerify,
  slhDsaSha2256fSign,
  slhDsaSha2256fVerify,
  slhDsaSha2256sSign,
  slhDsaSha2256sVerify,
  slhDsaShake128fSign,
  slhDsaShake128fVerify,
  slhDsaShake128sSign,
  slhDsaShake128sVerify,
  slhDsaShake192fSign,
  slhDsaShake192fVerify,
  slhDsaShake192sSign,
  slhDsaShake192sVerify,
  slhDsaShake256fSign,
  slhDsaShake256fVerify,
  slhDsaShake256sSign,
  slhDsaShake256sVerify,
} from "../mod.ts";

// Signing with a parameter set for small signatures (s) takes seconds, and
// several times longer with noble. To run only some of the benchmarks:
//
//   deno task bench --filter 128f
//   deno task bench --filter SHA2
//   deno task bench --filter verify
//
// "slhdsa" is the TypeScript implementation. "slhdsa-webcrypto" is only for
// what the Web Cryptography API does in this runtime.

const msg = new TextEncoder().encode("hello world");

type Op = "importKey" | "sign" | "verify";
type Fn = (...args: unknown[]) => Promise<unknown>;

const SIG_SIZE: Record<string, number> = {
  "SLH-DSA-SHAKE-128s": 7856,
  "SLH-DSA-SHAKE-128f": 17088,
  "SLH-DSA-SHAKE-192s": 16224,
  "SLH-DSA-SHAKE-192f": 35664,
  "SLH-DSA-SHAKE-256s": 29792,
  "SLH-DSA-SHAKE-256f": 49856,
  "SLH-DSA-SHA2-128s": 7856,
  "SLH-DSA-SHA2-128f": 17088,
  "SLH-DSA-SHA2-192s": 16224,
  "SLH-DSA-SHA2-192f": 35664,
  "SLH-DSA-SHA2-256s": 29792,
  "SLH-DSA-SHA2-256f": 49856,
};

// The calls which the Web Cryptography API completed with a result which the
// package takes: it signs or verifies again by itself otherwise. A call
// returns the promise of the runtime as it is, so that counting does not
// delay it.
const completed: Record<Op, number> = { importKey: 0, sign: 0, verify: 0 };
const proto = globalThis.SubtleCrypto?.prototype as unknown as
  | Record<Op, Fn>
  | undefined;
for (const op of Object.keys(completed) as Op[]) {
  const original = proto?.[op];
  if (proto === undefined || typeof original !== "function") continue;
  proto[op] = function (this: SubtleCrypto, ...args: unknown[]) {
    const res = original.apply(this, args);
    const alg = args[op === "importKey" ? 2 : 0] as Algorithm | undefined;
    const size = SIG_SIZE[alg?.name ?? ""];
    if (size !== undefined) {
      res.then((r) => {
        const accepted = op === "importKey" ||
          (op === "sign"
            ? (r as ArrayBuffer | undefined)?.byteLength === size
            : r === true);
        if (accepted) completed[op]++;
      }, () => {});
    }
    return res;
  };
}

interface Variant {
  readonly name: string;
  readonly software: boolean;
  /**
   * To be called before what is measured. The function which it returns
   * throws unless the Web Cryptography API has done `op` once since, so that
   * a fallback is never reported as "slhdsa-webcrypto".
   */
  watch(op: Op): () => void;
}

const JS: Variant = {
  name: "slhdsa",
  software: true,
  watch: () => () => {},
};

const WEBCRYPTO: Variant = {
  name: "slhdsa-webcrypto",
  software: false,
  watch(op: Op) {
    const before = completed[op];
    return () => {
      if (completed[op] !== before + 1) {
        throw new Error(`${op} fell back to the TypeScript implementation`);
      }
    };
  },
};

/** Whether the Web Cryptography API of the runtime takes a key. */
async function imports(
  name: string,
  format: "raw-public" | "raw-private",
  key: Uint8Array,
): Promise<boolean> {
  try {
    await crypto.subtle.importKey(
      format as "raw",
      key as Uint8Array<ArrayBuffer>,
      { name },
      false,
      [format === "raw-public" ? "verify" : "sign"],
    );
    return true;
  } catch {
    return false;
  }
}

const targets = [
  {
    name: "SLH-DSA-SHAKE-128s",
    n: 16,
    deriveKeyPair: deriveSlhDsaShake128sKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaShake128sSigner(
        sk,
        software
          ? { fallback: slhDsaShake128sSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaShake128sVerifier(
        pk,
        software
          ? { fallback: slhDsaShake128sVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_shake_128s,
  },
  {
    name: "SLH-DSA-SHAKE-128f",
    n: 16,
    deriveKeyPair: deriveSlhDsaShake128fKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaShake128fSigner(
        sk,
        software
          ? { fallback: slhDsaShake128fSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaShake128fVerifier(
        pk,
        software
          ? { fallback: slhDsaShake128fVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_shake_128f,
  },
  {
    name: "SLH-DSA-SHAKE-192s",
    n: 24,
    deriveKeyPair: deriveSlhDsaShake192sKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaShake192sSigner(
        sk,
        software
          ? { fallback: slhDsaShake192sSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaShake192sVerifier(
        pk,
        software
          ? { fallback: slhDsaShake192sVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_shake_192s,
  },
  {
    name: "SLH-DSA-SHAKE-192f",
    n: 24,
    deriveKeyPair: deriveSlhDsaShake192fKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaShake192fSigner(
        sk,
        software
          ? { fallback: slhDsaShake192fSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaShake192fVerifier(
        pk,
        software
          ? { fallback: slhDsaShake192fVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_shake_192f,
  },
  {
    name: "SLH-DSA-SHAKE-256s",
    n: 32,
    deriveKeyPair: deriveSlhDsaShake256sKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaShake256sSigner(
        sk,
        software
          ? { fallback: slhDsaShake256sSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaShake256sVerifier(
        pk,
        software
          ? { fallback: slhDsaShake256sVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_shake_256s,
  },
  {
    name: "SLH-DSA-SHAKE-256f",
    n: 32,
    deriveKeyPair: deriveSlhDsaShake256fKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaShake256fSigner(
        sk,
        software
          ? { fallback: slhDsaShake256fSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaShake256fVerifier(
        pk,
        software
          ? { fallback: slhDsaShake256fVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_shake_256f,
  },
  {
    name: "SLH-DSA-SHA2-128s",
    n: 16,
    deriveKeyPair: deriveSlhDsaSha2128sKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaSha2128sSigner(
        sk,
        software
          ? { fallback: slhDsaSha2128sSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaSha2128sVerifier(
        pk,
        software
          ? { fallback: slhDsaSha2128sVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_sha2_128s,
  },
  {
    name: "SLH-DSA-SHA2-128f",
    n: 16,
    deriveKeyPair: deriveSlhDsaSha2128fKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaSha2128fSigner(
        sk,
        software
          ? { fallback: slhDsaSha2128fSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaSha2128fVerifier(
        pk,
        software
          ? { fallback: slhDsaSha2128fVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_sha2_128f,
  },
  {
    name: "SLH-DSA-SHA2-192s",
    n: 24,
    deriveKeyPair: deriveSlhDsaSha2192sKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaSha2192sSigner(
        sk,
        software
          ? { fallback: slhDsaSha2192sSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaSha2192sVerifier(
        pk,
        software
          ? { fallback: slhDsaSha2192sVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_sha2_192s,
  },
  {
    name: "SLH-DSA-SHA2-192f",
    n: 24,
    deriveKeyPair: deriveSlhDsaSha2192fKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaSha2192fSigner(
        sk,
        software
          ? { fallback: slhDsaSha2192fSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaSha2192fVerifier(
        pk,
        software
          ? { fallback: slhDsaSha2192fVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_sha2_192f,
  },
  {
    name: "SLH-DSA-SHA2-256s",
    n: 32,
    deriveKeyPair: deriveSlhDsaSha2256sKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaSha2256sSigner(
        sk,
        software
          ? { fallback: slhDsaSha2256sSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaSha2256sVerifier(
        pk,
        software
          ? { fallback: slhDsaSha2256sVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_sha2_256s,
  },
  {
    name: "SLH-DSA-SHA2-256f",
    n: 32,
    deriveKeyPair: deriveSlhDsaSha2256fKeyPair,
    createSigner: (sk: Uint8Array, software: boolean) =>
      createSlhDsaSha2256fSigner(
        sk,
        software
          ? { fallback: slhDsaSha2256fSign, forceFallback: true }
          : undefined,
      ),
    createVerifier: (pk: Uint8Array, software: boolean) =>
      createSlhDsaSha2256fVerifier(
        pk,
        software
          ? { fallback: slhDsaSha2256fVerify, forceFallback: true }
          : undefined,
      ),
    noble: slh_dsa_sha2_256f,
  },
];

for (
  const { name, n, deriveKeyPair, createSigner, createVerifier, noble }
    of targets
) {
  const seed = new Uint8Array(3 * n);
  globalThis.crypto.getRandomValues(seed);
  // The key pair, the signers, the verifiers and the signature are made only
  // for the benchmarks which run, as making them takes seconds with some of
  // the parameter sets. A signer and a verifier hold a key, which signs and
  // verifies any number of messages.
  let keys: Promise<[Uint8Array, Uint8Array]> | undefined;
  let sig: Promise<Uint8Array> | undefined;
  const signers = new Map<Variant, ReturnType<typeof createSigner>>();
  const verifiers = new Map<Variant, ReturnType<typeof createVerifier>>();
  const getKeys = () => keys ??= deriveKeyPair(seed);
  const getSigner = (v: Variant) => {
    let signer = signers.get(v);
    if (signer === undefined) {
      signer = getKeys().then(([_pk, sk]) => createSigner(sk, v.software));
      signers.set(v, signer);
    }
    return signer;
  };
  const getVerifier = (v: Variant) => {
    let verifier = verifiers.get(v);
    if (verifier === undefined) {
      verifier = getKeys().then(([pk, _sk]) => createVerifier(pk, v.software));
      verifiers.set(v, verifier);
    }
    return verifier;
  };
  const getSig = () => sig ??= getSigner(JS).then((signer) => signer.sign(msg));

  // What each role is measured with: "slhdsa-webcrypto" for verifying where
  // the runtime takes a public key, for which any 2n octets do, and for
  // signing where it takes the private key as well. The key pair is made
  // for that at once, but only where the runtime has the parameter set.
  const variants = { sign: [JS], verify: [JS] };
  if (await imports(name, "raw-public", new Uint8Array(2 * n))) {
    variants.verify.push(WEBCRYPTO);
    if (await imports(name, "raw-private", (await getKeys())[1])) {
      variants.sign.push(WEBCRYPTO);
    }
  }

  Deno.bench(
    `${name} deriveKeyPair:slhdsa`,
    { group: `${name} keygen` },
    async () => {
      await deriveKeyPair(seed);
    },
  );

  Deno.bench(`${name} keygen:noble`, { group: `${name} keygen` }, () => {
    noble.keygen(seed);
  });

  // Creating a signer: the runtime checks the private key when it imports
  // it, which takes long with some of the parameter sets.
  for (const v of variants.sign) {
    Deno.bench(
      `${name} createSigner:${v.name}`,
      { group: `${name} createSigner` },
      async (b) => {
        const [_pk, sk] = await getKeys();
        const check = v.watch("importKey");
        b.start();
        const signer = await createSigner(sk, v.software);
        b.end();
        check();
        signer.destroy();
      },
    );
  }

  for (const v of variants.sign) {
    Deno.bench(
      `${name} sign:${v.name}`,
      { group: `${name} sign` },
      async (b) => {
        const signer = await getSigner(v);
        const check = v.watch("sign");
        b.start();
        await signer.sign(msg);
        b.end();
        check();
      },
    );
  }

  Deno.bench(`${name} sign:noble`, { group: `${name} sign` }, async (b) => {
    const [_pk, sk] = await getKeys();
    b.start();
    noble.sign(msg, sk);
    b.end();
  });

  for (const v of variants.verify) {
    Deno.bench(
      `${name} verify:${v.name}`,
      { group: `${name} verify` },
      async (b) => {
        const verifier = await getVerifier(v);
        const sig = await getSig();
        const check = v.watch("verify");
        b.start();
        await verifier.verify(sig, msg);
        b.end();
        check();
      },
    );
  }

  Deno.bench(`${name} verify:noble`, { group: `${name} verify` }, async (b) => {
    const [pk, _sk] = await getKeys();
    const sig = await getSig();
    b.start();
    noble.verify(sig, msg, pk);
    b.end();
  });
}
