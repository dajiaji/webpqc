// Key encapsulation with HQC-3: a sender and a recipient get the same shared
// secret, and only a ciphertext goes between them.
//
// No runtime has HQC in the Web Cryptography API so far: every function takes
// the TypeScript implementation of its operation as `fallback`.
import {
  createHqc3Decapsulator,
  createHqc3Encapsulator,
  generateHqc3KeyPair,
  hqc3Decap,
  hqc3Encap,
  hqc3KeyGen,
} from "@webpqc/hqc";

// The recipient generates a key pair, and shares the public key with the
// sender.
const [pkR, skR] = await generateHqc3KeyPair({ fallback: hqc3KeyGen });

// The sender encapsulates to the public key, and shares only the ciphertext
// with the recipient.
const sender = await createHqc3Encapsulator(pkR, { fallback: hqc3Encap });
const [ct, ssS] = await sender.encap();

// The recipient decapsulates the ciphertext with the private key.
const recipient = await createHqc3Decapsulator(skR, { fallback: hqc3Decap });
const ssR = await recipient.decap(ct);
// Erase the private key which the decapsulator holds.
recipient.destroy();

// Only this sample has both of them: it checks that they are the same.
if (ssS.length !== ssR.length || !ssS.every((octet, i) => octet === ssR[i])) {
  throw new Error("The shared secrets differ.");
}
console.log(
  `HQC-3: a public key of ${pkR.length} octets, a ciphertext of ` +
    `${ct.length} octets, and a shared secret of ${ssS.length} octets.`,
);
