import { assertEquals, assertRejects } from "@std/assert";
import { it } from "@std/testing/bdd";
import {
  createHqc3Decapsulator,
  createHqc3Encapsulator,
  deriveHqc3KeyPair,
  generateHqc3Decapsulator,
  generateHqc3KeyPair,
  hqc1Decap,
  hqc1Encap,
  hqc1KeyGen,
  hqc3Decap,
  hqc3Encap,
  hqc3KeyGen,
  HqcError,
} from "../mod.ts";

it("requires an explicit fallback for every operation", async () => {
  const seed = new Uint8Array(32);
  const [pk, sk] = await deriveHqc3KeyPair(seed, {
    fallback: hqc3KeyGen,
    forceFallback: true,
  });
  for (
    const run of [
      () => generateHqc3KeyPair(),
      () => deriveHqc3KeyPair(seed),
      () => createHqc3Decapsulator(sk),
      () => createHqc3Encapsulator(pk),
      () => generateHqc3Decapsulator(),
    ]
  ) {
    await assertRejects(run, HqcError, "not available");
  }
});

it("rejects a different parameter set or operation", async () => {
  const seed = new Uint8Array(32);
  const [pk, sk] = await generateHqc3KeyPair({
    fallback: hqc3KeyGen,
    forceFallback: true,
  });
  for (
    const run of [
      () => generateHqc3KeyPair({ fallback: hqc1KeyGen }),
      () => generateHqc3KeyPair({ fallback: hqc3Decap as never }),
      () => deriveHqc3KeyPair(seed, { fallback: hqc1KeyGen }),
      () => deriveHqc3KeyPair(seed, { fallback: hqc3Decap as never }),
      () => createHqc3Decapsulator(sk, { fallback: hqc1Decap }),
      () => createHqc3Decapsulator(sk, { fallback: hqc3KeyGen as never }),
      () => createHqc3Encapsulator(pk, { fallback: hqc1Encap }),
      () => createHqc3Encapsulator(pk, { fallback: hqc3KeyGen as never }),
      () => generateHqc3Decapsulator({ fallback: hqc1Decap }),
      () => generateHqc3Decapsulator({ fallback: hqc3KeyGen as never }),
    ]
  ) {
    await assertRejects(run, HqcError, "fallback is not the one");
  }
});

it("checks own options and rejects the old API before reading its value", async () => {
  const generate = generateHqc3KeyPair;
  const fallback = hqc3KeyGen;
  for (const value of [fallback, hqc3Decap, hqc3Encap]) {
    assertEquals(Object.isFrozen(value), true);
  }
  await assertRejects(
    () => generate(Object.create({ fallback })),
    HqcError,
    "not available",
  );
  await assertRejects(
    () => generate({ forceFallback: true }),
    HqcError,
    "needs",
  );
  await assertRejects(
    () => generate({ fallback, forceFallback: 1 as never }),
    HqcError,
    "must be a boolean",
  );
  const opts = {
    fallback,
    get useWebCrypto(): never {
      throw new Error("unexpected getter");
    },
  };
  await assertRejects(
    () => generate(opts),
    HqcError,
    "useWebCrypto was removed",
  );
});
