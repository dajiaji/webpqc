// A JWT signed with ML-DSA-65 (RFC 9964). The issuer publishes its public key
// as a JWK, and the verifier finds it by the "kid" of the JWT.
//
// @webpqc/jose has no algorithm of its own: it takes a signer or a verifier of
// @webpqc/mldsa (or @webpqc/slhdsa), which uses the Web Cryptography API of
// the runtime where it has ML-DSA, and the TypeScript implementation which it
// is given as `fallback` where it does not.
import {
  type AkpPublicJwk,
  calculateJwkThumbprint,
  decodeJwsHeader,
  exportPublicJwk,
  importPublicJwk,
  ML_DSA_65,
  signJwt,
  verifyJwt,
} from "@webpqc/jose";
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

// The issuer generates a key pair, and publishes the public key as a JWK:
// { kty: "AKP", alg: "ML-DSA-65", pub: "...", kid: "..." }. Its "kid" is the
// JWK Thumbprint of the key.
const [pk, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });
const kid = await calculateJwkThumbprint(ML_DSA_65, pk);
const jwks: { keys: AkpPublicJwk[] } = {
  keys: [{ ...exportPublicJwk(ML_DSA_65, pk), kid }],
};

// The issuer signs the claims. The times are in seconds.
const now = Math.floor(Date.now() / 1000);
const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
const jwt = await signJwt(
  signer,
  { iss: issuer, sub: "alice", aud: audience, iat: now, exp: now + 300 },
  { header: { typ: "JWT", kid } },
);
// Erase the private key which the signer holds.
signer.destroy();

// The verifier reads the header, which is not verified yet, only to find the
// key: it has to be one which the verifier trusts.
const jwk = jwks.keys.find((key) => key.kid === decodeJwsHeader(jwt).kid);
if (jwk === undefined) {
  throw new Error('No key of the issuer has the "kid" of the JWT.');
}
const verifier = await createMlDsa65Verifier(
  importPublicJwk(ML_DSA_65, jwk),
  { fallback: mlDsa65Verify },
);
// The signature is verified first, and then the claims: verifyJwt throws
// JoseError if one of them is not as expected.
const { header, claims } = await verifyJwt(verifier, jwt, {
  typ: "JWT",
  issuer,
  audience,
  requiredClaims: ["exp"],
});
if (claims.sub !== "alice") {
  throw new Error('The JWT does not have the "sub" which was signed.');
}
console.log(
  `A JWT of ${jwt.length} characters, signed with ${header.alg}, is valid: ` +
    `its "sub" is ${JSON.stringify(claims.sub)}.`,
);
