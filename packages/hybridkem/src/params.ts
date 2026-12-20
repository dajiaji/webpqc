import type { HybridKemParams } from "./interfaces.ts";

// The hybrid KEMs of draft-irtf-cfrg-concrete-hybrid-kems-04, Section 4,
// which the Web Cryptography API (WICG webcrypto-modern-algos) has. Each is
// a plain literal which only the functions of the hybrid KEM and those of
// its traditional component refer to.

/** The seed of a hybrid KEM, which is its private key, in octets. */
export const SEED_SIZE = 32;

/** MLKEM768-X25519: ML-KEM-768 and X25519, which is X-Wing. */
export const MLKEM768_X25519: HybridKemParams = {
  name: "MLKEM768-X25519",
  label: "\\.//^\\",
  pqSeedSize: 64,
  pqPublicKeySize: 1184,
  pqCiphertextSize: 1088,
  pqEncapSeedSize: 32,
  tSeedSize: 32,
  tPublicKeySize: 32,
  // Node.js 24.23.0 and 26.12.0 are the first which do not warn of it.
  node: [[24, 23], [26, 12]],
};

// Node.js warns of the two below in every version so far (26.14.0).

/** MLKEM768-P256: ML-KEM-768 and ECDH with P-256. */
export const MLKEM768_P256: HybridKemParams = {
  name: "MLKEM768-P256",
  label: "MLKEM768-P256",
  pqSeedSize: 64,
  pqPublicKeySize: 1184,
  pqCiphertextSize: 1088,
  pqEncapSeedSize: 32,
  tSeedSize: 128,
  tPublicKeySize: 65,
};

/** MLKEM1024-P384: ML-KEM-1024 and ECDH with P-384. */
export const MLKEM1024_P384: HybridKemParams = {
  name: "MLKEM1024-P384",
  label: "MLKEM1024-P384",
  pqSeedSize: 64,
  pqPublicKeySize: 1568,
  pqCiphertextSize: 1568,
  pqEncapSeedSize: 32,
  tSeedSize: 48,
  tPublicKeySize: 97,
};
