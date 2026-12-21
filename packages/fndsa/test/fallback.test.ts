import { assertEquals, assertRejects } from "@std/assert";
import { it } from "@std/testing/bdd";
import {
  createFnDsa512Signer,
  createFnDsa512Verifier,
  deriveFnDsa512KeyPair,
  fnDsa1024KeyGen,
  fnDsa1024Sign,
  fnDsa1024Verify,
  fnDsa512KeyGen,
  fnDsa512Sign,
  fnDsa512Verify,
  FnDsaError,
  generateFnDsa512KeyPair,
} from "../mod.ts";

it("requires an explicit fallback for every operation", async () => {
  const seed = new Uint8Array(48);
  const [pk, sk] = await deriveFnDsa512KeyPair(seed, {
    fallback: fnDsa512KeyGen,
    forceFallback: true,
  });
  for (
    const run of [
      () => generateFnDsa512KeyPair(),
      () => deriveFnDsa512KeyPair(seed),
      () => createFnDsa512Signer(sk),
      () => createFnDsa512Verifier(pk),
    ]
  ) {
    await assertRejects(run, FnDsaError, "not available");
  }
});

it("rejects a different parameter set or operation", async () => {
  const seed = new Uint8Array(48);
  const [pk, sk] = await generateFnDsa512KeyPair({
    fallback: fnDsa512KeyGen,
    forceFallback: true,
  });
  for (
    const run of [
      () => generateFnDsa512KeyPair({ fallback: fnDsa1024KeyGen }),
      () => generateFnDsa512KeyPair({ fallback: fnDsa512Sign as never }),
      () => deriveFnDsa512KeyPair(seed, { fallback: fnDsa1024KeyGen }),
      () => deriveFnDsa512KeyPair(seed, { fallback: fnDsa512Sign as never }),
      () => createFnDsa512Signer(sk, { fallback: fnDsa1024Sign }),
      () => createFnDsa512Signer(sk, { fallback: fnDsa512KeyGen as never }),
      () => createFnDsa512Verifier(pk, { fallback: fnDsa1024Verify }),
      () => createFnDsa512Verifier(pk, { fallback: fnDsa512KeyGen as never }),
    ]
  ) {
    await assertRejects(run, FnDsaError, "fallback is not the one");
  }
});

it("checks own options and rejects the old API before reading its value", async () => {
  const generate = generateFnDsa512KeyPair;
  const fallback = fnDsa512KeyGen;
  for (const value of [fallback, fnDsa512Sign, fnDsa512Verify]) {
    assertEquals(Object.isFrozen(value), true);
  }
  await assertRejects(
    () => generate(Object.create({ fallback })),
    FnDsaError,
    "not available",
  );
  await assertRejects(
    () => generate({ forceFallback: true }),
    FnDsaError,
    "needs",
  );
  await assertRejects(
    () => generate({ fallback, forceFallback: 1 as never }),
    FnDsaError,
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
    FnDsaError,
    "useWebCrypto was removed",
  );
});
