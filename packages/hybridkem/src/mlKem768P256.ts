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
import { MLKEM768_P256 } from "./params.ts";

// MLKEM768-P256: ML-KEM-768 and ECDH with P-256. The functions use the hybrid KEM of the
// runtime's Web Cryptography API, and refer to nothing of its components: an
// application bundles those only if it passes them as a `fallback`.

/**
 * Generates a key pair of MLKEM768-P256.
 *
 * It uses MLKEM768-P256 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemKeyGen} makes of the components, where
 * that does not have it. Without the option it rejects there.
 *
 * @param opts Options: see {@link HybridKemKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey]:
 *   1249 octets, and a 32-octet seed, which the Web Cryptography API also
 *   uses (`raw-seed`).
 * @throws {HybridKemError} If the options are not valid, or the hybrid KEM
 *   is not available.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem768P256Decapsulator,
 *   createMlKem768P256Encapsulator,
 *   createP256Decapsulator,
 *   createP256Encapsulator,
 *   deriveP256KeyPair,
 *   generateMlKem768P256KeyPair,
 *   hybridKemDecap,
 *   hybridKemEncap,
 *   hybridKemKeyGen,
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
 * // MLKEM768-P256 of the Web Cryptography API, and its components where the
 * // runtime does not have it: ML-KEM-768 and ECDH with P-256 of the Web
 * // Cryptography API, and ML-KEM-768 in TypeScript where it does not have that.
 * const [pk, sk] = await generateMlKem768P256KeyPair({
 *   fallback: hybridKemKeyGen(deriveMlKem768KeyPair, deriveP256KeyPair, {
 *     pq: { fallback: mlKem768KeyGen },
 *   }),
 * });
 *
 * const sender = await createMlKem768P256Encapsulator(pk, {
 *   fallback: hybridKemEncap(
 *     createMlKem768Encapsulator,
 *     createP256Encapsulator,
 *     { pq: { fallback: mlKem768Encap } },
 *   ),
 * });
 * const [ct, ssS] = await sender.encap();
 *
 * const recipient = await createMlKem768P256Decapsulator(sk, {
 *   fallback: hybridKemDecap(
 *     createMlKem768Decapsulator,
 *     createP256Decapsulator,
 *     { pq: { fallback: mlKem768Decap } },
 *   ),
 * });
 * const ssR = await recipient.decap(ct);
 * recipient.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateMlKem768P256KeyPair(
  opts?: HybridKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(MLKEM768_P256, opts);
}

/**
 * Derives a key pair of MLKEM768-P256 deterministically from a 32-octet seed,
 * which is the private key itself.
 *
 * It uses MLKEM768-P256 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemKeyGen} makes of the components, where
 * that does not have it or cannot tell the public key of a seed. Without
 * the option it rejects there.
 *
 * @param seed A 32-octet seed.
 * @param opts Options: see {@link HybridKemKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey]:
 *   1249 octets, and a copy of the seed.
 * @throws {HybridKemError} If the seed or the options are not valid, or the
 *   hybrid KEM is not available.
 *
 * @example
 *
 * ```ts
 * import { deriveMlKem768P256KeyPair } from "@webpqc/hybridkem";
 *
 * // The Web Cryptography API only: rejects where it does not have
 * // MLKEM768-P256.
 * async function publicKeyOf(sk: Uint8Array): Promise<Uint8Array> {
 *   const [pk] = await deriveMlKem768P256KeyPair(sk);
 *   return pk;
 * }
 * ```
 */
export function deriveMlKem768P256KeyPair(
  seed: Uint8Array,
  opts?: HybridKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(MLKEM768_P256, seed, opts);
}

/**
 * Creates an encapsulator of MLKEM768-P256 which holds a public key.
 *
 * It uses MLKEM768-P256 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemEncap} makes of the components, where
 * that does not have it or fails. Without the option it rejects there, and
 * the public key is checked as the runtime checks it; with the option, the
 * components check their parts of it on every runtime alike.
 *
 * @param pk A public key (1249 octets): the one of ML-KEM-768 followed by
 *   the one of ECDH with P-256.
 * @param opts Options: see {@link HybridKemEncapsulatorOptions}.
 * @returns A promise that resolves to a
 *   {@link HybridKemEncapsulatorInterface} instance, whose ciphertext is
 *   1153 octets in length and whose shared secret is 32.
 * @throws {HybridKemError} If the public key or the options are not valid,
 *   or the hybrid KEM is not available.
 *
 * @example
 *
 * ```ts
 * import { createMlKem768P256Encapsulator } from "@webpqc/hybridkem";
 *
 * // The Web Cryptography API only: rejects where it does not have
 * // MLKEM768-P256.
 * async function encap(pk: Uint8Array) {
 *   const sender = await createMlKem768P256Encapsulator(pk);
 *   const [ct, ss] = await sender.encap();
 *   return { alg: sender.alg, ct, ss }; // alg: "MLKEM768-P256"
 * }
 * ```
 */
export function createMlKem768P256Encapsulator(
  pk: Uint8Array,
  opts?: HybridKemEncapsulatorOptions,
): Promise<HybridKemEncapsulatorInterface> {
  return createEncapsulator(MLKEM768_P256, pk, opts);
}

/**
 * Creates a decapsulator of MLKEM768-P256 which holds a private key.
 *
 * It uses MLKEM768-P256 of the runtime's Web Cryptography API, and the option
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
 * import { createMlKem768P256Decapsulator } from "@webpqc/hybridkem";
 *
 * // The Web Cryptography API only: rejects where it does not have
 * // MLKEM768-P256.
 * async function decap(sk: Uint8Array, ct: Uint8Array) {
 *   const recipient = await createMlKem768P256Decapsulator(sk);
 *   try {
 *     return await recipient.decap(ct);
 *   } finally {
 *     recipient.destroy();
 *   }
 * }
 * ```
 */
export function createMlKem768P256Decapsulator(
  sk: Uint8Array,
  opts?: HybridKemDecapsulatorOptions,
): Promise<HybridKemDecapsulatorInterface> {
  return createDecapsulator(MLKEM768_P256, sk, opts);
}
