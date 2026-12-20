import type {
  HybridKemDecapsulatorInterface,
  HybridKemDecapsulatorOptions,
  HybridKemEncapsulatorInterface,
  HybridKemEncapsulatorOptions,
  HybridKemKeyGenOptions,
} from "./interfaces.ts";
import {
  createDecapsulator,
  createEncapsulator,
  deriveKeyPair,
  generateKeyPair,
} from "./kem.ts";
import { MLKEM768_X25519 } from "./params.ts";

// MLKEM768-X25519: ML-KEM-768 and X25519. The functions use the hybrid KEM of the
// runtime's Web Cryptography API, and refer to nothing of its components: an
// application bundles those only if it passes them as a `fallback`.

/**
 * Generates a key pair of MLKEM768-X25519.
 *
 * It uses MLKEM768-X25519 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemKeyGen} makes of the components, where
 * that does not have it. Without the option it rejects there.
 *
 * @param opts Options: see {@link HybridKemKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey]:
 *   1216 octets, and a 32-octet seed, which the Web Cryptography API also
 *   uses (`raw-seed`).
 * @throws {HybridKemError} If the options are not valid, or the hybrid KEM
 *   is not available.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem768X25519Decapsulator,
 *   createMlKem768X25519Encapsulator,
 *   createX25519Decapsulator,
 *   createX25519Encapsulator,
 *   deriveX25519KeyPair,
 *   generateMlKem768X25519KeyPair,
 *   hybridKemDecap,
 *   hybridKemEncap,
 *   hybridKemKeyGen,
 *   x25519,
 * } from "@webpqc/hybridkem";
 * import {
 *   createMlKem768Decapsulator,
 *   createMlKem768Encapsulator,
 *   deriveMlKem768KeyPair,
 *   mlKem768Decap,
 *   mlKem768Encap,
 *   mlKem768KeyGen,
 * } from "@webpqc/mlkem";
 *
 * // MLKEM768-X25519 of the Web Cryptography API, and its components where the
 * // runtime does not have it: ML-KEM-768 and X25519 of the Web
 * // Cryptography API, and those in TypeScript where it has neither.
 * const [pk, sk] = await generateMlKem768X25519KeyPair({
 *   fallback: hybridKemKeyGen(deriveMlKem768KeyPair, deriveX25519KeyPair, {
 *     pq: { fallback: mlKem768KeyGen }, t: { fallback: x25519 },
 *   }),
 * });
 *
 * const sender = await createMlKem768X25519Encapsulator(pk, {
 *   fallback: hybridKemEncap(
 *     createMlKem768Encapsulator,
 *     createX25519Encapsulator,
 *     { pq: { fallback: mlKem768Encap }, t: { fallback: x25519 } },
 *   ),
 * });
 * const [ct, ssS] = await sender.encap();
 *
 * const recipient = await createMlKem768X25519Decapsulator(sk, {
 *   fallback: hybridKemDecap(
 *     createMlKem768Decapsulator,
 *     createX25519Decapsulator,
 *     { pq: { fallback: mlKem768Decap }, t: { fallback: x25519 } },
 *   ),
 * });
 * const ssR = await recipient.decap(ct);
 * recipient.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateMlKem768X25519KeyPair(
  opts?: HybridKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(MLKEM768_X25519, opts);
}

/**
 * Derives a key pair of MLKEM768-X25519 deterministically from a 32-octet seed,
 * which is the private key itself.
 *
 * It uses MLKEM768-X25519 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemKeyGen} makes of the components, where
 * that does not have it or cannot tell the public key of a seed. Without
 * the option it rejects there.
 *
 * @param seed A 32-octet seed.
 * @param opts Options: see {@link HybridKemKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey]:
 *   1216 octets, and a copy of the seed.
 * @throws {HybridKemError} If the seed or the options are not valid, or the
 *   hybrid KEM is not available.
 *
 * @example
 *
 * ```ts
 * import { deriveMlKem768X25519KeyPair } from "@webpqc/hybridkem";
 *
 * // The Web Cryptography API only: rejects where it does not have
 * // MLKEM768-X25519.
 * async function publicKeyOf(sk: Uint8Array): Promise<Uint8Array> {
 *   const [pk] = await deriveMlKem768X25519KeyPair(sk);
 *   return pk;
 * }
 * ```
 */
export function deriveMlKem768X25519KeyPair(
  seed: Uint8Array,
  opts?: HybridKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(MLKEM768_X25519, seed, opts);
}

/**
 * Creates an encapsulator of MLKEM768-X25519 which holds a public key.
 *
 * It uses MLKEM768-X25519 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemEncap} makes of the components, where
 * that does not have it or fails. Without the option it rejects there, and
 * the public key is checked as the runtime checks it; with the option, the
 * components check their parts of it on every runtime alike.
 *
 * @param pk A public key (1216 octets): the one of ML-KEM-768 followed by
 *   the one of X25519.
 * @param opts Options: see {@link HybridKemEncapsulatorOptions}.
 * @returns A promise that resolves to a
 *   {@link HybridKemEncapsulatorInterface} instance, whose ciphertext is
 *   1120 octets in length and whose shared secret is 32.
 * @throws {HybridKemError} If the public key or the options are not valid,
 *   or the hybrid KEM is not available.
 *
 * @example
 *
 * ```ts
 * import { createMlKem768X25519Encapsulator } from "@webpqc/hybridkem";
 *
 * // The Web Cryptography API only: rejects where it does not have
 * // MLKEM768-X25519.
 * async function encap(pk: Uint8Array) {
 *   const sender = await createMlKem768X25519Encapsulator(pk);
 *   const [ct, ss] = await sender.encap();
 *   return { alg: sender.alg, ct, ss }; // alg: "MLKEM768-X25519"
 * }
 * ```
 */
export function createMlKem768X25519Encapsulator(
  pk: Uint8Array,
  opts?: HybridKemEncapsulatorOptions,
): Promise<HybridKemEncapsulatorInterface> {
  return createEncapsulator(MLKEM768_X25519, pk, opts);
}

/**
 * Creates a decapsulator of MLKEM768-X25519 which holds a private key.
 *
 * It uses MLKEM768-X25519 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemDecap} makes of the components, where
 * that does not have it, and for a ciphertext which it fails to
 * decapsulate. Without the option it rejects there, and the private key is
 * only in the Web Cryptography API, not in the memory of JavaScript.
 *
 * Call `destroy()` of the decapsulator to erase the private key which it
 * holds, when it is no longer needed.
 *
 * @param sk A private key: a 32-octet seed.
 * @param opts Options: see {@link HybridKemDecapsulatorOptions}.
 * @returns A promise that resolves to a
 *   {@link HybridKemDecapsulatorInterface} instance.
 * @throws {HybridKemError} If the private key or the options are not
 *   valid, or the hybrid KEM is not available.
 *
 * @example
 *
 * ```ts
 * import { createMlKem768X25519Decapsulator } from "@webpqc/hybridkem";
 *
 * // The Web Cryptography API only: rejects where it does not have
 * // MLKEM768-X25519.
 * async function decap(sk: Uint8Array, ct: Uint8Array) {
 *   const recipient = await createMlKem768X25519Decapsulator(sk);
 *   try {
 *     return await recipient.decap(ct);
 *   } finally {
 *     recipient.destroy();
 *   }
 * }
 * ```
 */
export function createMlKem768X25519Decapsulator(
  sk: Uint8Array,
  opts?: HybridKemDecapsulatorOptions,
): Promise<HybridKemDecapsulatorInterface> {
  return createDecapsulator(MLKEM768_X25519, sk, opts);
}
