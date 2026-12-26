// Signatures with SLH-DSA-SHA2-128f (NIST FIPS 205).
//
// Each function uses the Web Cryptography API of the runtime where it has
// SLH-DSA, and the TypeScript implementation which it is given as `fallback`
// where it does not: the sample runs on every runtime. The other parameter
// sets have the same functions, e.g. `createSlhDsaShake256sSigner` and
// `slhDsaShake256sSign` for SLH-DSA-SHAKE-256s.
import {
  createSlhDsaSha2128fSigner,
  createSlhDsaSha2128fVerifier,
  generateSlhDsaSha2128fKeyPair,
  slhDsaSha2128fKeyGen,
  slhDsaSha2128fSign,
  slhDsaSha2128fVerify,
} from "@webpqc/slhdsa";

// The signer generates a key pair, and shares the public key with the
// verifier.
const [pk, sk] = await generateSlhDsaSha2128fKeyPair({
  fallback: slhDsaSha2128fKeyGen,
});

// The TypeScript implementation blocks the thread while it signs, which can
// take seconds: use a worker where the thread has something else to do.
const signer = await createSlhDsaSha2128fSigner(sk, {
  fallback: slhDsaSha2128fSign,
});
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
// Erase the private key which the signer holds.
signer.destroy();

const verifier = await createSlhDsaSha2128fVerifier(pk, {
  fallback: slhDsaSha2128fVerify,
});
if (!(await verifier.verify(sig, msg))) {
  throw new Error("The signature is not valid.");
}
// The signature is not one of another message.
const other = new TextEncoder().encode("hello world!");
if (await verifier.verify(sig, other)) {
  throw new Error("The signature is valid for another message.");
}
console.log(
  `SLH-DSA-SHA2-128f: a public key of ${pk.length} octets, and a signature ` +
    `of ${sig.length} octets, which is valid.`,
);
