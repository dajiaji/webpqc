// Use the same npm build on each runtime. Exercise the runtime's digest,
// UTF-8 decoder (including BOM and fatal errors) and float handling.
/**
 * @param {typeof import("../../../../npm/webpqc-cose/esm/mod.js")} cose
 * @param {typeof import("../../../../npm/webpqc-mldsa/esm/mod.js")} mldsa
 */
export async function exercise(cose, mldsa) {
  const {
    ML_DSA_65,
    calculateCoseKeyThumbprint,
    exportPublicCoseKey,
    importPublicCoseKey,
    signCoseSign1,
    signCwt,
    verifyCwt,
    decodeCwtHeader,
    CoseError,
  } = cose;
  const [pk, sk] = await mldsa.generateMlDsa65KeyPair({
    fallback: mldsa.mlDsa65KeyGen,
  });
  const kid = await calculateCoseKeyThumbprint(ML_DSA_65, pk);
  const key = exportPublicCoseKey(ML_DSA_65, pk, { kid, keyOps: [2] });
  const verifier = await mldsa.createMlDsa65Verifier(
    importPublicCoseKey(ML_DSA_65, key),
    { fallback: mldsa.mlDsa65Verify },
  );
  const signer = await mldsa.createMlDsa65Signer(sk, {
    fallback: mldsa.mlDsa65Sign,
  });
  try {
    const sub = "\ufeff利用者";
    const token = await signCwt(signer, { sub, exp: 10.25 }, {
      tagged: true,
      protectedHeader: new Map([[4, kid]]),
    });
    const header = decodeCwtHeader(token).protectedHeader;
    const actualKid = header.get(4);
    if (
      header.get(16) !== 61 || kid.length !== 32 ||
      !(actualKid instanceof Uint8Array) || actualKid.length !== kid.length ||
      !kid.every((b, i) => b === actualKid[i])
    ) throw new Error("invalid CWT header");
    const { claims } = await verifyCwt(verifier, token, {
      subject: sub,
      now: 10,
    });
    if (claims.exp !== 10.25) throw new Error("invalid expiration");
    // Two manually encoded NumericDates, half and single precision.
    const dates = await signCoseSign1(
      signer,
      Uint8Array.of(
        0xa2,
        6,
        0xf9,
        0x3e,
        0,
        4,
        0xfa,
        0x40,
        0x50,
        0,
        0,
      ),
      { protectedHeader: new Map([[16, 61]]) },
    );
    const result = await verifyCwt(verifier, dates, { now: 2 });
    if (result.claims.iat !== 1.5 || result.claims.exp !== 3.25) {
      throw new Error("invalid dates");
    }
    const invalid = /** @type {const} */ ([
      [Uint8Array.of(0xa0), new Map()],
      [Uint8Array.of(0xa1, 2, 0x61, 0xff), new Map([[16, 61]])],
    ]);
    for (const [payload, protectedHeader] of invalid) {
      const bad = await signCoseSign1(signer, payload, { protectedHeader });
      try {
        await verifyCwt(verifier, bad);
        throw new Error("invalid CWT was accepted");
      } catch (error) {
        if (!(error instanceof CoseError)) throw error;
      }
    }
    return "ok";
  } finally {
    signer.destroy();
  }
}
