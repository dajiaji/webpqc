import { HqcDecapsulator } from "./hqcDecapsulator.ts";
import { HqcEncapsulator } from "./hqcEncapsulator.ts";
import { deriveKeyPair, generateKeyPair } from "./hqcKeyGen.ts";
import type {
  HqcDecapFallback,
  HqcDecapsulatorInterface,
  HqcDecapsulatorOptions,
  HqcEncapFallback,
  HqcEncapsulatorInterface,
  HqcEncapsulatorOptions,
  HqcKeyGenFallback,
  HqcKeyGenOptions,
} from "./interfaces.ts";
import { requireFallback } from "./fallback.ts";
import { HQC_1 } from "./params.ts";

// Keep the fallback initializers free of property reads for tree shaking.
const ALG = "HQC-1";

/** TypeScript fallback for {@link generateHqc1KeyPair} and {@link deriveHqc1KeyPair}. */
export const hqc1KeyGen: HqcKeyGenFallback = /* @__PURE__ */ Object.freeze<
  HqcKeyGenFallback
>({
  alg: ALG,
  _generateKeyPair: () => generateKeyPair(HQC_1),
  _deriveKeyPair: (seed) => deriveKeyPair(HQC_1, seed),
});

/** TypeScript fallback for {@link createHqc1Encapsulator}. */
export const hqc1Encap: HqcEncapFallback = /* @__PURE__ */ Object.freeze<
  HqcEncapFallback
>({
  alg: ALG,
  _encapsulator: (pk) => HqcEncapsulator._create(HQC_1, pk),
});

/** TypeScript fallback for {@link createHqc1Decapsulator} and {@link generateHqc1Decapsulator}. */
export const hqc1Decap: HqcDecapFallback = /* @__PURE__ */ Object.freeze<
  HqcDecapFallback
>({
  alg: ALG,
  _decapsulator: (sk) => HqcDecapsulator._create(HQC_1, sk),
  _generateDecapsulator: () => HqcDecapsulator._generate(HQC_1),
});

/**
 * Generates a key pair of HQC-1 (NIST security category 1).
 *
 * The private key is the 32-octet seed which the key pair is derived from
 * (`seed_kem`: the compressed format of the HQC specifications), and the
 * public key is 2241 octets in length.
 *
 * @param opts Pass {@link hqc1KeyGen} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createHqc1Decapsulator,
 *   createHqc1Encapsulator,
 *   generateHqc1KeyPair,
 *   hqc1KeyGen,
 *   hqc1Encap,
 *   hqc1Decap,
 * } from "@webpqc/hqc";
 *
 * const [pk, sk] = await generateHqc1KeyPair({ fallback: hqc1KeyGen });
 *
 * const encapsulator = await createHqc1Encapsulator(pk, { fallback: hqc1Encap });
 * const [ct, ssS] = await encapsulator.encap();
 *
 * const decapsulator = await createHqc1Decapsulator(sk, { fallback: hqc1Decap });
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export async function generateHqc1KeyPair(
  opts?: HqcKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return await requireFallback(ALG, opts, "_generateKeyPair")
    ._generateKeyPair();
}

/**
 * Derives a key pair of HQC-1 deterministically from a 32-octet seed.
 *
 * The private key is a copy of the seed, as the seed is the private key.
 *
 * @param seed A 32-octet seed (`seed_kem` in the HQC specifications).
 * @param opts Pass {@link hqc1KeyGen} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export async function deriveHqc1KeyPair(
  seed: Uint8Array,
  opts?: HqcKeyGenOptions,
): Promise<[Uint8Array, Uint8Array]> {
  return await requireFallback(ALG, opts, "_deriveKeyPair")
    ._deriveKeyPair(seed);
}

/**
 * Creates an HQC-1 (NIST security category 1) encapsulator which holds a
 * public key.
 *
 * The ciphertext is 4433 octets in length, and the shared secret 32 octets.
 *
 * @param pk A public key (2241 octets).
 * @param opts Pass {@link hqc1Encap} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to an {@link HqcEncapsulatorInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createHqc1Encapsulator,
 *   hqc1Encap,
 * } from "@webpqc/hqc";
 *
 * async function encap(pk: Uint8Array) {
 *   const encapsulator = await createHqc1Encapsulator(pk, { fallback: hqc1Encap });
 *   const [ct, ss] = await encapsulator.encap();
 *   return { ct, ss };
 * }
 * ```
 */
export async function createHqc1Encapsulator(
  pk: Uint8Array,
  opts?: HqcEncapsulatorOptions,
): Promise<HqcEncapsulatorInterface> {
  return await requireFallback(ALG, opts, "_encapsulator")._encapsulator(
    pk,
  );
}

/**
 * Creates an HQC-1 (NIST security category 1) decapsulator which holds a
 * private key.
 *
 * Call `destroy()` of the decapsulator to erase the private key which it
 * holds, when it is no longer needed.
 *
 * @param sk A private key: a 32-octet seed.
 * @param opts Pass {@link hqc1Decap} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to an {@link HqcDecapsulatorInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createHqc1Decapsulator,
 *   createHqc1Encapsulator,
 *   generateHqc1KeyPair,
 *   hqc1KeyGen,
 *   hqc1Encap,
 *   hqc1Decap,
 * } from "@webpqc/hqc";
 *
 * const [pk, sk] = await generateHqc1KeyPair({ fallback: hqc1KeyGen });
 * const [ct, _ss] = await (await createHqc1Encapsulator(pk, { fallback: hqc1Encap })).encap();
 * const decapsulator = await createHqc1Decapsulator(sk, { fallback: hqc1Decap });
 * const ss = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * ```
 */
export async function createHqc1Decapsulator(
  sk: Uint8Array,
  opts?: HqcDecapsulatorOptions,
): Promise<HqcDecapsulatorInterface> {
  return await requireFallback(ALG, opts, "_decapsulator")._decapsulator(
    sk,
  );
}

/**
 * Generates a key pair of HQC-1 (NIST security category 1), and creates a
 * decapsulator which holds its private key: for a key pair which is used and
 * thrown away.
 *
 * It keeps the private key as key generation leaves it, where
 * {@link createHqc1Decapsulator} derives it from the seed again after
 * {@link generateHqc1KeyPair}, and the private key never leaves the
 * decapsulator. Use those to store or to transfer a private key.
 *
 * @param opts Pass {@link hqc1Decap} as `fallback`. Without it the call rejects.
 * @returns A promise that resolves to [publicKey, decapsulator]. The public
 *   key is 2241 octets in length.
 *
 * @example
 *
 * ```ts
 * import {
 *   createHqc1Encapsulator,
 *   generateHqc1Decapsulator,
 *   hqc1Decap,
 *   hqc1Encap,
 * } from "@webpqc/hqc";
 *
 * const [pk, decapsulator] = await generateHqc1Decapsulator({ fallback: hqc1Decap });
 *
 * // The peer, which is given pk, sends ct back.
 * const [ct, ssS] = await (await createHqc1Encapsulator(pk, { fallback: hqc1Encap })).encap();
 *
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export async function generateHqc1Decapsulator(
  opts?: HqcDecapsulatorOptions,
): Promise<[Uint8Array, HqcDecapsulatorInterface]> {
  return await requireFallback(ALG, opts, "_generateDecapsulator")
    ._generateDecapsulator();
}
