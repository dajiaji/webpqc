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
import { MLKEM1024_P384 } from "./params.ts";

// MLKEM1024-P384: ML-KEM-1024 and ECDH with P-384. The functions use the hybrid KEM of the
// runtime's Web Cryptography API, and refer to nothing of its components: an
// application bundles those only if it passes them as a `fallback`.

/**
 * Generates a key pair of MLKEM1024-P384.
 *
 * It uses MLKEM1024-P384 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemKeyGen} makes of the components, where
 * that does not have it. Without the option it rejects there.
 *
 * @param opts Options: see {@link HybridKemKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey]:
 *   1665 octets, and a 32-octet seed, which the Web Cryptography API also
 *   uses (`raw-seed`).
 * @throws {HybridKemError} If the options are not valid, or the hybrid KEM
 *   is not available.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem1024P384Decapsulator,
 *   createMlKem1024P384Encapsulator,
 *   createP384Decapsulator,
 *   createP384Encapsulator,
 *   deriveP384KeyPair,
 *   generateMlKem1024P384KeyPair,
 *   hybridKemDecap,
 *   hybridKemEncap,
 *   hybridKemKeyGen,
 * } from "@webpqc/hybridkem";
 * import {
 *   createMlKem1024Decapsulator,
 *   createMlKem1024Encapsulator,
 *   deriveMlKem1024KeyPair,
 *   mlKem1024Decap,
 *   mlKem1024Encap,
 *   mlKem1024KeyGen,
 * } from "@webpqc/mlkem";
 *
 * // MLKEM1024-P384 of the Web Cryptography API, and its components where the
 * // runtime does not have it: ML-KEM-1024 and ECDH with P-384 of the Web
 * // Cryptography API, and ML-KEM-1024 in TypeScript where it does not have that.
 * const [pk, sk] = await generateMlKem1024P384KeyPair({
 *   fallback: hybridKemKeyGen(deriveMlKem1024KeyPair, deriveP384KeyPair, {
 *     pq: { fallback: mlKem1024KeyGen },
 *   }),
 * });
 *
 * const sender = await createMlKem1024P384Encapsulator(pk, {
 *   fallback: hybridKemEncap(
 *     createMlKem1024Encapsulator,
 *     createP384Encapsulator,
 *     { pq: { fallback: mlKem1024Encap } },
 *   ),
 * });
 * const [ct, ssS] = await sender.encap();
 *
 * const recipient = await createMlKem1024P384Decapsulator(sk, {
 *   fallback: hybridKemDecap(
 *     createMlKem1024Decapsulator,
 *     createP384Decapsulator,
 *     { pq: { fallback: mlKem1024Decap } },
 *   ),
 * });
 * const ssR = await recipient.decap(ct);
 * recipient.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateMlKem1024P384KeyPair(
  opts?: HybridKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(MLKEM1024_P384, opts);
}

/**
 * Derives a key pair of MLKEM1024-P384 deterministically from a 32-octet seed,
 * which is the private key itself.
 *
 * It uses MLKEM1024-P384 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemKeyGen} makes of the components, where
 * that does not have it or cannot tell the public key of a seed. Without
 * the option it rejects there.
 *
 * @param seed A 32-octet seed.
 * @param opts Options: see {@link HybridKemKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey]:
 *   1665 octets, and a copy of the seed.
 * @throws {HybridKemError} If the seed or the options are not valid, or the
 *   hybrid KEM is not available.
 *
 * @example
 *
 * ```ts
 * import { deriveMlKem1024P384KeyPair } from "@webpqc/hybridkem";
 *
 * // The Web Cryptography API only: rejects where it does not have
 * // MLKEM1024-P384.
 * async function publicKeyOf(sk: Uint8Array): Promise<Uint8Array> {
 *   const [pk] = await deriveMlKem1024P384KeyPair(sk);
 *   return pk;
 * }
 * ```
 */
export function deriveMlKem1024P384KeyPair(
  seed: Uint8Array,
  opts?: HybridKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(MLKEM1024_P384, seed, opts);
}

/**
 * Creates an encapsulator of MLKEM1024-P384 which holds a public key.
 *
 * It uses MLKEM1024-P384 of the runtime's Web Cryptography API, and the option
 * `fallback`, which {@link hybridKemEncap} makes of the components, where
 * that does not have it or fails. Without the option it rejects there, and
 * the public key is checked as the runtime checks it; with the option, the
 * components check their parts of it on every runtime alike.
 *
 * @param pk A public key (1665 octets): the one of ML-KEM-1024 followed by
 *   the one of ECDH with P-384.
 * @param opts Options: see {@link HybridKemEncapsulatorOptions}.
 * @returns A promise that resolves to a
 *   {@link HybridKemEncapsulatorInterface} instance, whose ciphertext is
 *   1665 octets in length and whose shared secret is 32.
 * @throws {HybridKemError} If the public key or the options are not valid,
 *   or the hybrid KEM is not available.
 *
 * @example
 *
 * ```ts
 * import { createMlKem1024P384Encapsulator } from "@webpqc/hybridkem";
 *
 * // The Web Cryptography API only: rejects where it does not have
 * // MLKEM1024-P384.
 * async function encap(pk: Uint8Array) {
 *   const sender = await createMlKem1024P384Encapsulator(pk);
 *   const [ct, ss] = await sender.encap();
 *   return { alg: sender.alg, ct, ss }; // alg: "MLKEM1024-P384"
 * }
 * ```
 */
export function createMlKem1024P384Encapsulator(
  pk: Uint8Array,
  opts?: HybridKemEncapsulatorOptions,
): Promise<HybridKemEncapsulatorInterface> {
  return createEncapsulator(MLKEM1024_P384, pk, opts);
}

/**
 * Creates a decapsulator of MLKEM1024-P384 which holds a private key.
 *
 * It uses MLKEM1024-P384 of the runtime's Web Cryptography API, and the option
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
 * import { createMlKem1024P384Decapsulator } from "@webpqc/hybridkem";
 *
 * // The Web Cryptography API only: rejects where it does not have
 * // MLKEM1024-P384.
 * async function decap(sk: Uint8Array, ct: Uint8Array) {
 *   const recipient = await createMlKem1024P384Decapsulator(sk);
 *   try {
 *     return await recipient.decap(ct);
 *   } finally {
 *     recipient.destroy();
 *   }
 * }
 * ```
 */
export function createMlKem1024P384Decapsulator(
  sk: Uint8Array,
  opts?: HybridKemDecapsulatorOptions,
): Promise<HybridKemDecapsulatorInterface> {
  return createDecapsulator(MLKEM1024_P384, sk, opts);
}
