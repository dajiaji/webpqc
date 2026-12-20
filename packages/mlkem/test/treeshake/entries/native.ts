// Every function of ML-KEM-768 which uses the Web Cryptography API, with no
// fallback.
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
  generateMlKem768Decapsulator,
  generateMlKem768KeyPair,
} from "../../../mod.ts";

export const functions = [
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
  generateMlKem768Decapsulator,
  generateMlKem768KeyPair,
];
