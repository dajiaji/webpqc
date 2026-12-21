import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  createMlDsa44Signer,
  createMlDsa44Verifier,
  createMlDsa65Signer,
  createMlDsa65Verifier,
  createMlDsa87Signer,
  createMlDsa87Verifier,
  deriveMlDsa44KeyPair,
  deriveMlDsa65KeyPair,
  deriveMlDsa87KeyPair,
  expandMlDsa44PrivateKey,
  expandMlDsa65PrivateKey,
  expandMlDsa87PrivateKey,
  mlDsa44KeyGen,
  mlDsa44Sign,
  mlDsa44Verify,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
  mlDsa87KeyGen,
  mlDsa87Sign,
  mlDsa87Verify,
} from "../mod.ts";

const msg = new TextEncoder().encode("hello world");

const targets = [
  {
    name: "ML-DSA-44",
    deriveKeyPair: (seed: Uint8Array) =>
      deriveMlDsa44KeyPair(seed, {
        fallback: mlDsa44KeyGen,
        forceFallback: true,
      }),
    expandPrivateKey: expandMlDsa44PrivateKey,
    createSigner: (sk: Uint8Array) =>
      createMlDsa44Signer(sk, { fallback: mlDsa44Sign }),
    createVerifier: (pk: Uint8Array) =>
      createMlDsa44Verifier(pk, { fallback: mlDsa44Verify }),
    noble: ml_dsa44,
  },
  {
    name: "ML-DSA-65",
    deriveKeyPair: (seed: Uint8Array) =>
      deriveMlDsa65KeyPair(seed, {
        fallback: mlDsa65KeyGen,
        forceFallback: true,
      }),
    expandPrivateKey: expandMlDsa65PrivateKey,
    createSigner: (sk: Uint8Array) =>
      createMlDsa65Signer(sk, { fallback: mlDsa65Sign }),
    createVerifier: (pk: Uint8Array) =>
      createMlDsa65Verifier(pk, { fallback: mlDsa65Verify }),
    noble: ml_dsa65,
  },
  {
    name: "ML-DSA-87",
    deriveKeyPair: (seed: Uint8Array) =>
      deriveMlDsa87KeyPair(seed, {
        fallback: mlDsa87KeyGen,
        forceFallback: true,
      }),
    expandPrivateKey: expandMlDsa87PrivateKey,
    createSigner: (sk: Uint8Array) =>
      createMlDsa87Signer(sk, { fallback: mlDsa87Sign }),
    createVerifier: (pk: Uint8Array) =>
      createMlDsa87Verifier(pk, { fallback: mlDsa87Verify }),
    noble: ml_dsa87,
  },
];

for (
  const {
    name,
    deriveKeyPair,
    expandPrivateKey,
    createSigner,
    createVerifier,
    noble,
  } of targets
) {
  const seed = new Uint8Array(32);
  globalThis.crypto.getRandomValues(seed);
  // The private key is the seed, and noble takes the expanded form.
  const [pk, sk] = await deriveKeyPair(seed);
  const expanded = await expandPrivateKey(sk);
  const signer = await createSigner(sk);
  const verifier = await createVerifier(pk);
  const sig = await signer.sign(msg);

  Deno.bench(
    `${name} deriveKeyPair:mldsa`,
    { group: `${name} keygen` },
    async () => {
      await deriveKeyPair(seed);
    },
  );

  Deno.bench(`${name} keygen:noble`, { group: `${name} keygen` }, () => {
    noble.keygen(seed);
  });

  // A signer and a verifier hold a key, which signs and verifies any number
  // of messages.
  Deno.bench(`${name} sign:mldsa`, { group: `${name} sign` }, async () => {
    await signer.sign(msg);
  });

  // Creating a signer for each message, from a seed and from a private key
  // in the expanded form.
  Deno.bench(
    `${name} createSigner(seed)+sign:mldsa`,
    { group: `${name} sign` },
    async () => {
      await (await createSigner(sk)).sign(msg);
    },
  );

  Deno.bench(
    `${name} createSigner(expanded)+sign:mldsa`,
    { group: `${name} sign` },
    async () => {
      await (await createSigner(expanded)).sign(msg);
    },
  );

  Deno.bench(`${name} sign:noble`, { group: `${name} sign` }, () => {
    noble.sign(msg, expanded);
  });

  Deno.bench(`${name} verify:mldsa`, { group: `${name} verify` }, async () => {
    await verifier.verify(sig, msg);
  });

  Deno.bench(
    `${name} createVerifier+verify:mldsa`,
    { group: `${name} verify` },
    async () => {
      await (await createVerifier(pk)).verify(sig, msg);
    },
  );

  Deno.bench(`${name} verify:noble`, { group: `${name} verify` }, () => {
    noble.verify(sig, msg, pk);
  });
}
