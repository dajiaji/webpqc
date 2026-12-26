// Key encapsulation with ML-KEM-768 (NIST FIPS 203): a sender and a recipient
// get the same shared secret, and only a ciphertext goes between them.
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from "@webpqc/mlkem";

// The recipient generates a key pair, and shares the public key with the
// sender. The private key is a 64-octet seed.
const [pkR, skR] = await generateMlKem768KeyPair();

// The sender encapsulates to the public key, and shares only the ciphertext
// with the recipient.
const sender = await createMlKem768Encapsulator(pkR);
const [ct, ssS] = await sender.encap();

// The recipient decapsulates the ciphertext with the private key.
const recipient = await createMlKem768Decapsulator(skR);
const ssR = await recipient.decap(ct);
// Erase the private key which the decapsulator holds.
recipient.destroy();

// Only this sample has both of them: it checks that they are the same.
if (ssS.length !== ssR.length || !ssS.every((octet, i) => octet === ssR[i])) {
  throw new Error("The shared secrets differ.");
}
console.log(
  `ML-KEM-768: a public key of ${pkR.length} octets, a ciphertext of ` +
    `${ct.length} octets, and a shared secret of ${ssS.length} octets.`,
);
