// Signatures with ML-DSA-65 (NIST FIPS 204).
//
// Each function uses the Web Cryptography API of the runtime where it has
// ML-DSA, and the TypeScript implementation which it is given as `fallback`
// where it does not: the sample runs on every runtime.
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
} from "@webpqc/mldsa";

// The signer generates a key pair, and shares the public key with the
// verifier. The private key is a 32-octet seed.
const [pk, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });

const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
// Erase the private key which the signer holds.
signer.destroy();

const verifier = await createMlDsa65Verifier(pk, { fallback: mlDsa65Verify });
if (!(await verifier.verify(sig, msg))) {
  throw new Error("The signature is not valid.");
}
// The signature is not one of another message.
const other = new TextEncoder().encode("hello world!");
if (await verifier.verify(sig, other)) {
  throw new Error("The signature is valid for another message.");
}
console.log(
  `ML-DSA-65: a public key of ${pk.length} octets, and a signature of ` +
    `${sig.length} octets, which is valid.`,
);
