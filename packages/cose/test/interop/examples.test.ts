import { assertEquals } from "@std/assert";
import * as ml from "@webpqc/mldsa";
import * as fn from "@webpqc/fndsa";
import * as slh from "@webpqc/slhdsa";
import { drafts, mlDsa } from "../vectors/examples.ts";
import {
  calculateCoseKeyThumbprint,
  exportPrivateCoseKey,
  FN_DSA_1024,
  FN_DSA_512,
  importKeyPairCoseKey,
  importPrivateCoseKey,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  signCoseSign1,
  signCwt,
  SLH_DSA_SHAKE_128S,
  verifyCoseSign1,
  verifyCwt,
} from "../../mod.ts";

function hex(value: string): Uint8Array {
  return Uint8Array.from(value.match(/../g)!, (x) => parseInt(x, 16));
}

for (
  const [i, [alg, derive, createSigner, createVerifier]] of ([
    [
      ML_DSA_44,
      (seed: Uint8Array) =>
        ml.deriveMlDsa44KeyPair(seed, { fallback: ml.mlDsa44KeyGen }),
      (sk: Uint8Array) =>
        ml.createMlDsa44Signer(sk, { fallback: ml.mlDsa44Sign }),
      (pk: Uint8Array) =>
        ml.createMlDsa44Verifier(pk, { fallback: ml.mlDsa44Verify }),
    ],
    [
      ML_DSA_65,
      (seed: Uint8Array) =>
        ml.deriveMlDsa65KeyPair(seed, { fallback: ml.mlDsa65KeyGen }),
      (sk: Uint8Array) =>
        ml.createMlDsa65Signer(sk, { fallback: ml.mlDsa65Sign }),
      (pk: Uint8Array) =>
        ml.createMlDsa65Verifier(pk, { fallback: ml.mlDsa65Verify }),
    ],
    [
      ML_DSA_87,
      (seed: Uint8Array) =>
        ml.deriveMlDsa87KeyPair(seed, { fallback: ml.mlDsa87KeyGen }),
      (sk: Uint8Array) =>
        ml.createMlDsa87Signer(sk, { fallback: ml.mlDsa87Sign }),
      (pk: Uint8Array) =>
        ml.createMlDsa87Verifier(pk, { fallback: ml.mlDsa87Verify }),
    ],
  ] as const).entries()
) {
  Deno.test("RFC 9964 Appendix A.2 " + alg.alg, async () => {
    const key = hex(mlDsa[i].key);
    const [pk, sk] = await importKeyPairCoseKey(alg, key, derive);
    const verifier = await createVerifier(pk);
    const { protectedHeader, payload } = await verifyCoseSign1(
      verifier,
      hex(mlDsa[i].sign1),
    );
    assertEquals(
      protectedHeader.get(4),
      await calculateCoseKeyThumbprint(alg, pk),
    );
    assertEquals(protectedHeader.get(4), key.slice(4, 36));
    const signer = await createSigner(sk);
    try {
      const aad = Uint8Array.of(1, 2);
      const signed = await signCoseSign1(signer, payload, {
        protectedHeader,
        externalAad: aad,
        detached: true,
        tagged: false,
      });
      assertEquals(
        (await verifyCoseSign1(verifier, signed, {
          externalAad: aad,
          detachedPayload: payload,
        })).payload,
        payload,
      );
      const token = await signCwt(signer, { iss: "example", exp: 123 }, {
        tagged: true,
      });
      assertEquals(
        (await verifyCwt(verifier, token, { issuer: "example", now: 100 }))
          .claims.exp,
        123,
      );
    } finally {
      signer.destroy();
    }
  });
}

for (
  const [i, [alg, createSigner, createVerifier]] of ([
    [
      SLH_DSA_SHAKE_128S,
      (sk: Uint8Array) =>
        slh.createSlhDsaShake128sSigner(sk, {
          fallback: slh.slhDsaShake128sSign,
        }),
      (pk: Uint8Array) =>
        slh.createSlhDsaShake128sVerifier(pk, {
          fallback: slh.slhDsaShake128sVerify,
        }),
    ],
    [
      FN_DSA_512,
      (sk: Uint8Array) =>
        fn.createFnDsa512Signer(sk, { fallback: fn.fnDsa512Sign }),
      (pk: Uint8Array) =>
        fn.createFnDsa512Verifier(pk, { fallback: fn.fnDsa512Verify }),
    ],
    [
      FN_DSA_1024,
      (sk: Uint8Array) =>
        fn.createFnDsa1024Signer(sk, { fallback: fn.fnDsa1024Sign }),
      (pk: Uint8Array) =>
        fn.createFnDsa1024Verifier(pk, { fallback: fn.fnDsa1024Verify }),
    ],
  ] as const).entries()
) {
  Deno.test("I-D COSE_Sign1 and key pair " + alg.alg, async () => {
    const v = drafts[i];
    const pk = hex(v.pub);
    const verifier = await createVerifier(pk);
    const { payload } = await verifyCoseSign1(verifier, hex(v.sign1));
    assertEquals(new TextDecoder().decode(payload), "fake");
    const key = exportPrivateCoseKey(alg, pk, hex(v.priv));
    const signer = await createSigner(importPrivateCoseKey(alg, key));
    try {
      const signed = await signCoseSign1(signer, payload);
      assertEquals((await verifyCoseSign1(verifier, signed)).payload, payload);
    } finally {
      signer.destroy();
    }
  });
}
