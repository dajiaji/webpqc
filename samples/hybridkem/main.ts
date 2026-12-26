// Key encapsulation with X-Wing, a PQ/T hybrid KEM of ML-KEM-768 and X25519:
// the shared secret is safe as long as one of the two is.
//
// Pass the ML-KEM-768 and X25519 functions to @webpqc/hybridkem. Each ML-KEM
// callback supplies a TypeScript fallback for runtimes without ML-KEM-768.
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
  mlKem768Decap,
  mlKem768Encap,
  mlKem768KeyGen,
} from "@webpqc/mlkem";

// The recipient generates a key pair, and shares the public key with the
// sender.
const [pkR, skR] = await generateHybridKemKeyPair(
  (seed) => deriveMlKem768KeyPair(seed, { fallback: mlKem768KeyGen }),
  deriveX25519KeyPair,
);

// The sender encapsulates to the public key, and shares only the ciphertext
// with the recipient.
const sender = await createHybridKemEncapsulator(
  pkR,
  (pk) => createMlKem768Encapsulator(pk, { fallback: mlKem768Encap }),
  createX25519Encapsulator,
);
const [ct, ssS] = await sender.encap();

// The recipient decapsulates the ciphertext with the private key.
const recipient = await createHybridKemDecapsulator(
  skR,
  (sk) => createMlKem768Decapsulator(sk, { fallback: mlKem768Decap }),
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
