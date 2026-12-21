import {
  createFnDsa1024Signer,
  createFnDsa1024Verifier,
  createFnDsa512Signer,
  createFnDsa512Verifier,
  fnDsa1024KeyGen,
  fnDsa1024Sign,
  fnDsa1024Verify,
  fnDsa512KeyGen,
  fnDsa512Sign,
  fnDsa512Verify,
  generateFnDsa1024KeyPair,
  generateFnDsa512KeyPair,
} from "../mod.ts";

const msg = new TextEncoder().encode("hello world");

for (
  const s of [
    {
      name: "FN-DSA-512",
      keygen: fnDsa512KeyGen,
      sign: fnDsa512Sign,
      verify: fnDsa512Verify,
      generateKeyPair: generateFnDsa512KeyPair,
      createSigner: createFnDsa512Signer,
      createVerifier: createFnDsa512Verifier,
    },
    {
      name: "FN-DSA-1024",
      keygen: fnDsa1024KeyGen,
      sign: fnDsa1024Sign,
      verify: fnDsa1024Verify,
      generateKeyPair: generateFnDsa1024KeyPair,
      createSigner: createFnDsa1024Signer,
      createVerifier: createFnDsa1024Verifier,
    },
  ]
) {
  const group = s.name;
  const [pk, sk] = await s.generateKeyPair({ fallback: s.keygen });
  const signer = await s.createSigner(sk, { fallback: s.sign });
  const verifier = await s.createVerifier(pk, { fallback: s.verify });
  const sig = await signer.sign(msg);

  Deno.bench(`keygen:${s.name}`, { group }, async () => {
    const [_pk, _sk] = await s.generateKeyPair({ fallback: s.keygen });
  });

  Deno.bench(`createSigner:${s.name}`, { group }, async () => {
    const _signer = await s.createSigner(sk, { fallback: s.sign });
  });

  Deno.bench(`sign:${s.name}`, { group }, async () => {
    const _sig = await signer.sign(msg);
  });

  Deno.bench(`createVerifier:${s.name}`, { group }, async () => {
    const _verifier = await s.createVerifier(pk, { fallback: s.verify });
  });

  Deno.bench(`verify:${s.name}`, { group }, async () => {
    const _ok = await verifier.verify(sig, msg);
  });
}
