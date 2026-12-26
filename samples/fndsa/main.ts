// Signatures with FN-DSA-512: Falcon of the round 3 submission, as FIPS 206 is
// not published yet. The signatures of the package will change with it.
//
// No runtime has FN-DSA in the Web Cryptography API so far: every function
// takes the TypeScript implementation of its operation as `fallback`.
import {
  createFnDsa512Signer,
  createFnDsa512Verifier,
  fnDsa512KeyGen,
  fnDsa512Sign,
  fnDsa512Verify,
  generateFnDsa512KeyPair,
} from "@webpqc/fndsa";

// The signer generates a key pair, and shares the public key with the
// verifier.
const [pk, sk] = await generateFnDsa512KeyPair({ fallback: fnDsa512KeyGen });

const signer = await createFnDsa512Signer(sk, { fallback: fnDsa512Sign });
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
// Erase the private key which the signer holds.
signer.destroy();

const verifier = await createFnDsa512Verifier(pk, { fallback: fnDsa512Verify });
if (!(await verifier.verify(sig, msg))) {
  throw new Error("The signature is not valid.");
}
// The signature is not one of another message.
const other = new TextEncoder().encode("hello world!");
if (await verifier.verify(sig, other)) {
  throw new Error("The signature is valid for another message.");
}
console.log(
  `FN-DSA-512: a public key of ${pk.length} octets, and a signature of ` +
    `${sig.length} octets, which is valid.`,
);
