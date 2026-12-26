// A CWT (CBOR Web Token, RFC 8392) signed with ML-DSA-65. The issuer shares
// its public key as a COSE_Key.
//
// @webpqc/cose has no algorithm of its own: it takes a signer or a verifier of
// @webpqc/mldsa, which uses the Web Cryptography API of the runtime where it
// has ML-DSA, and the TypeScript implementation which it is given as
// `fallback` where it does not.
import {
  calculateCoseKeyThumbprint,
  exportPublicCoseKey,
  importPublicCoseKey,
  ML_DSA_65,
  signCwt,
  verifyCwt,
} from "@webpqc/cose";
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
} from "@webpqc/mldsa";

const issuer = "https://issuer.example";
const audience = "https://app.example";

// The issuer generates a key pair, and shares the public key as a COSE_Key,
// which is CBOR: its "kid" is the COSE Key Thumbprint of the key, and it is
// for verifying only (key_ops 2).
const [pk, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });
const kid = await calculateCoseKeyThumbprint(ML_DSA_65, pk);
const coseKey = exportPublicCoseKey(ML_DSA_65, pk, { kid, keyOps: [2] });

// The issuer signs the claims. The times are in seconds.
const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
const token = await signCwt(signer, {
  iss: issuer,
  sub: "alice",
  aud: audience,
  exp: Math.floor(Date.now() / 1000) + 300,
});
// Erase the private key which the signer holds.
signer.destroy();

// The verifier has the COSE_Key of the issuer, which it trusts.
const verifier = await createMlDsa65Verifier(
  importPublicCoseKey(ML_DSA_65, coseKey),
  { fallback: mlDsa65Verify },
);
// verifyCwt throws CoseError if the signature or one of the claims is not as
// expected.
const { claims } = await verifyCwt(verifier, token, {
  issuer,
  audience,
  requiredClaims: ["exp", "sub"],
});
if (claims.sub !== "alice") {
  throw new Error('The CWT does not have the "sub" which was signed.');
}
console.log(
  `A CWT of ${token.length} octets, signed with ML-DSA-65, is valid: ` +
    `its "sub" is ${JSON.stringify(claims.sub)}.`,
);
