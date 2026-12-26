// PASETO Version 6 tokens: one which is encrypted with a shared key
// ("v6.local"), and one which is signed with ML-DSA-44 ("v6.public").
//
// The keys are PASERK strings. ML-DSA is not a part of @webpqc/paseto: the
// functions of @webpqc/mldsa are passed to it. They use the Web Cryptography
// API of the runtime where it has ML-DSA, and the TypeScript implementation
// which they are given as `fallback` where it does not.
import {
  createV6Decryptor,
  createV6Encryptor,
  createV6Signer,
  createV6Verifier,
  encodeV6LocalKey,
  encodeV6PublicKey,
  encodeV6SecretKey,
  signClaims,
  verifyClaims,
} from "@webpqc/paseto";
import {
  createMlDsa44Signer,
  createMlDsa44Verifier,
  deriveMlDsa44KeyPair,
  generateMlDsa44KeyPair,
  mlDsa44KeyGen,
  mlDsa44Sign,
  mlDsa44Verify,
} from "@webpqc/mldsa";

// An encrypted token: both sides have the key, which stays secret.
const localKey = encodeV6LocalKey(crypto.getRandomValues(new Uint8Array(32)));

const encryptor = await createV6Encryptor(localKey);
const encrypted = await encryptor.encrypt(
  new TextEncoder().encode("hello world"),
);
encryptor.destroy();

const decryptor = await createV6Decryptor(localKey);
const { payload } = await decryptor.decrypt(encrypted);
decryptor.destroy();
if (new TextDecoder().decode(payload) !== "hello world") {
  throw new Error("The payload is not the one which was encrypted.");
}
console.log(`${encrypted.slice(0, 24)}... is decrypted.`);

// A signed token: anyone can read its payload, and whoever has the public key
// can verify it. Use a key for one version and one purpose only.
const [pk, sk] = await generateMlDsa44KeyPair({ fallback: mlDsa44KeyGen });

const signer = await createV6Signer(
  encodeV6SecretKey(sk),
  (seed) => deriveMlDsa44KeyPair(seed, { fallback: mlDsa44KeyGen }),
  (sk) => createMlDsa44Signer(sk, { fallback: mlDsa44Sign }),
);
const signed = await signClaims(
  signer,
  { iss: "https://issuer.example", sub: "alice", aud: "https://app.example" },
  { expiresIn: 300 }, // seconds
);
// Erase the private key which the signer holds.
signer.destroy();

const verifier = await createV6Verifier(
  encodeV6PublicKey(pk),
  (pk) => createMlDsa44Verifier(pk, { fallback: mlDsa44Verify }),
);
// verifyClaims throws PasetoError if the signature or one of the claims is not
// as expected.
const { claims } = await verifyClaims(verifier, signed, {
  issuer: "https://issuer.example",
  audience: "https://app.example",
});
if (claims.sub !== "alice") {
  throw new Error('The token does not have the "sub" which was signed.');
}
console.log(
  `${signed.slice(0, 24)}... is valid: its "sub" is ` +
    `${JSON.stringify(claims.sub)}.`,
);
