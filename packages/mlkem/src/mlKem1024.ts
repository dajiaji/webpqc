import type {
  MlKemDecapFallback,
  MlKemDecapsulatorInterface,
  MlKemDecapsulatorOptions,
  MlKemEncapFallback,
  MlKemEncapsulatorInterface,
  MlKemEncapsulatorOptions,
  MlKemKeyGenFallback,
  MlKemKeyGenOptions,
} from "./interfaces.ts";
import {
  createDecapsulator,
  createEncapsulator,
  deriveKeyPair,
  generateDecapsulator,
  generateKeyPair,
} from "./kem.ts";
import { MlKemDecapsulator } from "./mlKemDecapsulator.ts";
import { MlKemEncapsulator } from "./mlKemEncapsulator.ts";
import {
  deriveKeyPair as deriveKeyPairTs,
  expandPrivateKey,
  generateKeyPair as generateKeyPairTs,
} from "./mlKemKeyGen.ts";
import {
  ML_KEM_1024,
  ML_KEM_1024_DECAP,
  ML_KEM_1024_ENCAP,
  ML_KEM_1024_KEYGEN,
} from "./params.ts";

// The functions use the runtime's Web Cryptography API, and refer to nothing
// of the implementation in TypeScript, which is what the three values below
// are: an application bundles of it what it passes as the option `fallback`.
// They are plain literals, so that a bundler drops the ones which are not
// used.

/**
 * The key generation of ML-KEM-1024 in TypeScript: the option `fallback` of
 * {@link generateMlKem1024KeyPair} and {@link deriveMlKem1024KeyPair}, for the
 * runtimes whose Web Cryptography API does not have ML-KEM-1024.
 *
 * @example
 *
 * ```ts
 * import { generateMlKem1024KeyPair, mlKem1024KeyGen } from "@webpqc/mlkem";
 *
 * const [pk, sk] = await generateMlKem1024KeyPair({ fallback: mlKem1024KeyGen });
 * ```
 */
export const mlKem1024KeyGen: MlKemKeyGenFallback = {
  alg: "ML-KEM-1024",
  _generateKeyPair: () => generateKeyPairTs(ML_KEM_1024_KEYGEN),
  _deriveKeyPair: (seed) => deriveKeyPairTs(ML_KEM_1024_KEYGEN, seed),
};

/**
 * The encapsulation of ML-KEM-1024 in TypeScript: the option `fallback` of
 * {@link createMlKem1024Encapsulator}, for the runtimes whose Web Cryptography
 * API does not have ML-KEM-1024, and for encapsulation with a `seed`.
 *
 * @example
 *
 * ```ts
 * import { createMlKem1024Encapsulator, mlKem1024Encap } from "@webpqc/mlkem";
 *
 * async function encap(pk: Uint8Array) {
 *   const encapsulator = await createMlKem1024Encapsulator(pk, {
 *     fallback: mlKem1024Encap,
 *   });
 *   return await encapsulator.encap();
 * }
 * ```
 */
export const mlKem1024Encap: MlKemEncapFallback = {
  alg: "ML-KEM-1024",
  _encapsulator: (pk) => MlKemEncapsulator._create(ML_KEM_1024_ENCAP, pk),
};

/**
 * The decapsulation of ML-KEM-1024 in TypeScript: the option `fallback` of
 * {@link createMlKem1024Decapsulator} and {@link generateMlKem1024Decapsulator},
 * for the runtimes whose Web Cryptography API does not have ML-KEM-1024, and
 * for a private key in the expanded form.
 *
 * @example
 *
 * ```ts
 * import { createMlKem1024Decapsulator, mlKem1024Decap } from "@webpqc/mlkem";
 *
 * async function decap(sk: Uint8Array, ct: Uint8Array) {
 *   const decapsulator = await createMlKem1024Decapsulator(sk, {
 *     fallback: mlKem1024Decap,
 *   });
 *   try {
 *     return await decapsulator.decap(ct);
 *   } finally {
 *     decapsulator.destroy();
 *   }
 * }
 * ```
 */
export const mlKem1024Decap: MlKemDecapFallback = {
  alg: "ML-KEM-1024",
  _decapsulator: (sk) => MlKemDecapsulator._create(ML_KEM_1024_DECAP, sk),
  _generateDecapsulator: () => MlKemDecapsulator._generate(ML_KEM_1024_DECAP),
};

/**
 * Generates a key pair of ML-KEM-1024 (NIST security category 5).
 *
 * The private key is the 64-octet seed of FIPS 203 (`d || z`), and the public
 * key is 1568 octets in length.
 *
 * The runtime's Web Cryptography API generates the key pair. Where it does
 * not have ML-KEM-1024, the option `fallback` does, which is
 * {@link mlKem1024KeyGen}, and the call rejects without.
 *
 * @param opts Options: see {@link MlKemKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem1024Decapsulator,
 *   createMlKem1024Encapsulator,
 *   generateMlKem1024KeyPair,
 *   mlKem1024Decap,
 *   mlKem1024Encap,
 *   mlKem1024KeyGen,
 * } from "@webpqc/mlkem";
 *
 * const [pk, sk] = await generateMlKem1024KeyPair({ fallback: mlKem1024KeyGen });
 *
 * const encapsulator = await createMlKem1024Encapsulator(pk, {
 *   fallback: mlKem1024Encap,
 * });
 * const [ct, ssS] = await encapsulator.encap();
 *
 * const decapsulator = await createMlKem1024Decapsulator(sk, {
 *   fallback: mlKem1024Decap,
 * });
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateMlKem1024KeyPair(
  opts?: MlKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(ML_KEM_1024, opts);
}

/**
 * Derives a key pair of ML-KEM-1024 deterministically from a 64-octet seed.
 *
 * The private key is a copy of the seed, as the seed is the private key.
 *
 * The runtime's Web Cryptography API derives the public key. Where it does
 * not have ML-KEM-1024, the option `fallback` does, which is
 * {@link mlKem1024KeyGen}, and the call rejects without.
 *
 * @param seed A 64-octet seed (`d || z` in FIPS 203).
 * @param opts Options: see {@link MlKemKeyGenOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveMlKem1024KeyPair(
  seed: Uint8Array,
  opts?: MlKemKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(ML_KEM_1024, seed, opts);
}

/**
 * Expands a private key of ML-KEM-1024, which is a 64-octet seed, to the
 * decapsulation key of FIPS 203, which is 3168 octets in length.
 *
 * It is for interoperability with an implementation which needs the
 * expanded form. {@link createMlKem1024Decapsulator} accepts both of them,
 * the expanded form with the option `fallback` only.
 *
 * The implementation in TypeScript expands it on every runtime, as the Web
 * Cryptography API does not give the expanded form.
 *
 * @param seed A 64-octet seed (`d || z` in FIPS 203).
 * @returns A promise that resolves to the private key in the expanded form.
 */
export function expandMlKem1024PrivateKey(
  seed: Uint8Array,
): Promise<Uint8Array> {
  return expandPrivateKey(ML_KEM_1024_KEYGEN, seed);
}

/**
 * Creates an ML-KEM-1024 (NIST security category 5) encapsulator which
 * holds a public key.
 *
 * The ciphertext is 1568 octets in length, and the shared secret 32 octets.
 *
 * The runtime's Web Cryptography API encapsulates. Where it does not have
 * ML-KEM-1024, the option `fallback` does, which is {@link mlKem1024Encap},
 * and the call rejects without.
 *
 * @param pk A public key (1568 octets).
 * @param opts Options: see {@link MlKemEncapsulatorOptions}.
 * @returns A promise that resolves to an {@link MlKemEncapsulatorInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createMlKem1024Encapsulator, mlKem1024Encap } from "@webpqc/mlkem";
 *
 * async function encap(pk: Uint8Array) {
 *   const encapsulator = await createMlKem1024Encapsulator(pk, {
 *     fallback: mlKem1024Encap,
 *   });
 *   const [ct, ss] = await encapsulator.encap();
 *   return { ct, ss };
 * }
 * ```
 */
export function createMlKem1024Encapsulator(
  pk: Uint8Array,
  opts?: MlKemEncapsulatorOptions,
): Promise<MlKemEncapsulatorInterface> {
  return createEncapsulator(ML_KEM_1024, pk, opts);
}

/**
 * Creates an ML-KEM-1024 (NIST security category 5) decapsulator which
 * holds a private key.
 *
 * Call `destroy()` of the decapsulator to erase the private key which it
 * holds, when it is no longer needed.
 *
 * The runtime's Web Cryptography API decapsulates. Where it does not have
 * ML-KEM-1024, and for a private key in the expanded form, the option
 * `fallback` does, which is {@link mlKem1024Decap}, and the call rejects
 * without. Without it, the decapsulator keeps the private key in the Web
 * Cryptography API only.
 *
 * @param sk A private key: a 64-octet seed, or a decapsulation key of
 *   FIPS 203 (3168 octets).
 * @param opts Options: see {@link MlKemDecapsulatorOptions}.
 * @returns A promise that resolves to an {@link MlKemDecapsulatorInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem1024Decapsulator,
 *   createMlKem1024Encapsulator,
 *   generateMlKem1024KeyPair,
 *   mlKem1024Decap,
 *   mlKem1024Encap,
 *   mlKem1024KeyGen,
 * } from "@webpqc/mlkem";
 *
 * const [pk, sk] = await generateMlKem1024KeyPair({ fallback: mlKem1024KeyGen });
 * const encapsulator = await createMlKem1024Encapsulator(pk, {
 *   fallback: mlKem1024Encap,
 * });
 * const [ct, _ss] = await encapsulator.encap();
 * const decapsulator = await createMlKem1024Decapsulator(sk, {
 *   fallback: mlKem1024Decap,
 * });
 * const ss = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * ```
 */
export function createMlKem1024Decapsulator(
  sk: Uint8Array,
  opts?: MlKemDecapsulatorOptions,
): Promise<MlKemDecapsulatorInterface> {
  return createDecapsulator(ML_KEM_1024, sk, opts);
}

/**
 * Generates a key pair of ML-KEM-1024 (NIST security category 5), and
 * creates a decapsulator which holds its private key: for a key pair which
 * is used and thrown away.
 *
 * The private key never leaves the decapsulator. Use
 * {@link generateMlKem1024KeyPair} and {@link createMlKem1024Decapsulator} to
 * store or to transfer a private key.
 *
 * The runtime's Web Cryptography API generates the key pair. The private key
 * stays there and cannot be exported: this implementation never has it.
 * `decap` then rejects if the Web Cryptography API fails, as there is no key
 * to fall back with. Where the runtime does not have ML-KEM-1024, the option
 * `fallback` generates the key pair, which is {@link mlKem1024Decap}, and the
 * call rejects without.
 *
 * @param opts Options: see {@link MlKemDecapsulatorOptions}.
 * @returns A promise that resolves to [publicKey, decapsulator]. The public
 *   key is 1568 octets in length.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem1024Encapsulator,
 *   generateMlKem1024Decapsulator,
 *   mlKem1024Decap,
 *   mlKem1024Encap,
 * } from "@webpqc/mlkem";
 *
 * const [pk, decapsulator] = await generateMlKem1024Decapsulator({
 *   fallback: mlKem1024Decap,
 * });
 *
 * // The peer, which is given pk, sends ct back.
 * const encapsulator = await createMlKem1024Encapsulator(pk, {
 *   fallback: mlKem1024Encap,
 * });
 * const [ct, ssS] = await encapsulator.encap();
 *
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateMlKem1024Decapsulator(
  opts?: MlKemDecapsulatorOptions,
): Promise<[Uint8Array, MlKemDecapsulatorInterface]> {
  return generateDecapsulator(ML_KEM_1024, opts);
}
