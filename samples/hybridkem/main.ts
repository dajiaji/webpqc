// Key encapsulation with X-Wing, a PQ/T hybrid KEM of ML-KEM-768 and X25519:
// the shared secret is safe as long as one of the two is.
//
// Each operation uses the X-Wing (MLKEM768-X25519) of the Web Cryptography API
// when available. The fallback does the same with ML-KEM-768 and X25519, for
// the runtimes without X-Wing: `pq.fallback` provides a TypeScript
// implementation of ML-KEM-768 for those without ML-KEM-768 either.
import {
  createMlKem768X25519Decapsulator,
  createMlKem768X25519Encapsulator,
  createX25519Decapsulator,
  createX25519Encapsulator,
  deriveX25519KeyPair,
  generateMlKem768X25519KeyPair,
  hybridKemDecap,
  hybridKemEncap,
  hybridKemKeyGen,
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
// sender. The private key is a 32-octet seed.
const [pkR, skR] = await generateMlKem768X25519KeyPair({
  fallback: hybridKemKeyGen(deriveMlKem768KeyPair, deriveX25519KeyPair, {
    pq: { fallback: mlKem768KeyGen },
  }),
});

// The sender encapsulates to the public key, and shares only the ciphertext
// with the recipient.
const sender = await createMlKem768X25519Encapsulator(pkR, {
  fallback: hybridKemEncap(
    createMlKem768Encapsulator,
    createX25519Encapsulator,
    { pq: { fallback: mlKem768Encap } },
  ),
});
const [ct, ssS] = await sender.encap();

// The recipient decapsulates the ciphertext with the private key.
const recipient = await createMlKem768X25519Decapsulator(skR, {
  fallback: hybridKemDecap(
    createMlKem768Decapsulator,
    createX25519Decapsulator,
    { pq: { fallback: mlKem768Decap } },
  ),
});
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
