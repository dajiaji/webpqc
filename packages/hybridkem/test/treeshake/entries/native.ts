// Every function of MLKEM768-X25519, with no fallback.
import {
  createMlKem768X25519Decapsulator,
  createMlKem768X25519Encapsulator,
  deriveMlKem768X25519KeyPair,
  generateMlKem768X25519KeyPair,
} from "../../../mod.ts";

export const functions = [
  createMlKem768X25519Decapsulator,
  createMlKem768X25519Encapsulator,
  deriveMlKem768X25519KeyPair,
  generateMlKem768X25519KeyPair,
];
