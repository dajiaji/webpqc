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
      ml.deriveMlDsa44KeyPair,
      ml.createMlDsa44Signer,
      ml.createMlDsa44Verifier,
    ],
    [
      ML_DSA_65,
      ml.deriveMlDsa65KeyPair,
      ml.createMlDsa65Signer,
      ml.createMlDsa65Verifier,
    ],
    [
      ML_DSA_87,
      ml.deriveMlDsa87KeyPair,
      ml.createMlDsa87Signer,
      ml.createMlDsa87Verifier,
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
      slh.createSlhDsaShake128sSigner,
      slh.createSlhDsaShake128sVerifier,
    ],
    [FN_DSA_512, fn.createFnDsa512Signer, fn.createFnDsa512Verifier],
    [FN_DSA_1024, fn.createFnDsa1024Signer, fn.createFnDsa1024Verifier],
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
