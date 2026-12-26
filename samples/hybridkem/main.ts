// Key encapsulation with X-Wing, a PQ/T hybrid KEM of ML-KEM-768 and X25519:
// the shared secret is safe as long as one of the two is.
//
// The post-quantum component is not a part of @webpqc/hybridkem: the functions
// of @webpqc/mlkem are passed to it, with the ones of X25519.
import {
  createHybridKemDecapsulator,
  createHybridKemEncapsulator,
  createX25519Decapsulator,
  createX25519Encapsulator,
  deriveX25519KeyPair,
  generateHybridKemKeyPair,
} from "@webpqc/hybridkem";
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
} from "@webpqc/mlkem";

// The recipient generates a key pair, and shares the public key with the
// sender.
const [pkR, skR] = await generateHybridKemKeyPair(
  deriveMlKem768KeyPair,
  deriveX25519KeyPair,
);

// The sender encapsulates to the public key, and shares only the ciphertext
// with the recipient.
const sender = await createHybridKemEncapsulator(
  pkR,
  createMlKem768Encapsulator,
  createX25519Encapsulator,
);
const [ct, ssS] = await sender.encap();

// The recipient decapsulates the ciphertext with the private key.
const recipient = await createHybridKemDecapsulator(
  skR,
  createMlKem768Decapsulator,
  createX25519Decapsulator,
);
const ssR = await recipient.decap(ct);
// Erase the private key which the decapsulator holds.
recipient.destroy();

// Only this sample has both of them: it checks that they are the same.
if (ssS.length !== ssR.length || !ssS.every((octet, i) => octet === ssR[i])) {
  throw new Error("The shared secrets differ.");
}
console.log(
  `X-Wing: a public key of ${pkR.length} octets, a ciphertext of ` +
    `${ct.length} octets, and a shared secret of ${ssS.length} octets.`,
);
