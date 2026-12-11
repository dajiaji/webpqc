import { HybridKemError } from "./errors.ts";
import { expandSeed } from "./hash.ts";
import type {
  DeriveKemKeyPair,
  DeriveTraditionalKeyPair,
  KemCreateOptions,
} from "./interfaces.ts";
import {
  concat,
  copyOf,
  ownOption,
  paramsOf,
  pqOptionsOf,
  randomBytes,
} from "./utils.ts";

/** The seed of a hybrid KEM, which is its private key, in octets. */
export const SEED_SIZE = 32;

/**
 * Derives a key pair of a hybrid KEM deterministically from a 32-octet seed
 * (DeriveKeyPair of draft-irtf-cfrg-hybrid-kems, Section 5.5).
 *
 * The hybrid KEM is the one of the traditional component: MLKEM768-X25519
 * for {@link deriveX25519KeyPair}, MLKEM768-P256 for
 * {@link deriveP256KeyPair}, and MLKEM1024-P384 for {@link deriveP384KeyPair}.
 * The private key is a copy of the seed, as the seed is the private key, and
 * the public key is the one of the post-quantum component followed by the
 * one of the traditional component.
 *
 * @param seed A 32-octet seed.
 * @param derivePq The function of the post-quantum component which derives
 *   a key pair: `deriveMlKem768KeyPair` or `deriveMlKem1024KeyPair` of
 *   `@webpqc/mlkem`.
 * @param deriveT The function of the traditional component which derives a
 *   key pair.
 * @param opts Options, which the function of each component is given: see
 *   {@link KemCreateOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 * @throws {HybridKemError} If the seed or a function of a component is not
 *   valid, or the two components are not of one hybrid KEM.
 */
export async function deriveHybridKemKeyPair<
  O extends KemCreateOptions = KemCreateOptions,
>(
  seed: Uint8Array,
  derivePq: DeriveKemKeyPair,
  deriveT: DeriveTraditionalKeyPair<O>,
  opts?: O,
): Promise<[Uint8Array, Uint8Array]> {
  let sk: Uint8Array | undefined;
  let expanded: Uint8Array | undefined;
  try {
    const p = paramsOf(deriveT);
    sk = copyOf(seed, SEED_SIZE, "seed");
    expanded = expandSeed(sk, p.pqSeedSize + p.tSeedSize);
    const [pkPq, skPq] = await derivePq(
      expanded.subarray(0, p.pqSeedSize),
      pqOptionsOf(ownOption(opts, "useWebCrypto")),
    );
    // The private key of a component is not what the hybrid KEM keeps.
    skPq.fill(0);
    const [pkT, skT] = await deriveT(expanded.subarray(p.pqSeedSize), opts);
    skT.fill(0);
    if (
      pkPq.length !== p.pqPublicKeySize || pkT.length !== p.tPublicKeySize
    ) {
      throw new Error(`the components are not those of ${p.name}`);
    }
    return [concat(pkPq, pkT), sk];
  } catch (e: unknown) {
    sk?.fill(0);
    throw new HybridKemError(e);
  } finally {
    expanded?.fill(0);
  }
}

/**
 * Generates a key pair of a hybrid KEM (GenerateKeyPair of
 * draft-irtf-cfrg-hybrid-kems, Section 5.2).
 *
 * The hybrid KEM is the one of the traditional component: see
 * {@link deriveHybridKemKeyPair}. The private key is a 32-octet seed, which
 * the Web Cryptography API also uses (`raw-seed`).
 *
 * @param derivePq The function of the post-quantum component which derives
 *   a key pair: `deriveMlKem768KeyPair` or `deriveMlKem1024KeyPair` of
 *   `@webpqc/mlkem`.
 * @param deriveT The function of the traditional component which derives a
 *   key pair.
 * @param opts Options, which the function of each component is given: see
 *   {@link KemCreateOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 * @throws {HybridKemError} If a function of a component is not valid, or the
 *   two components are not of one hybrid KEM.
 *
 * @example
 *
 * ```ts
 * import {
 *   createHybridKemDecapsulator,
 *   createHybridKemEncapsulator,
 *   createX25519Decapsulator,
 *   createX25519Encapsulator,
 *   deriveX25519KeyPair,
 *   generateHybridKemKeyPair,
 * } from "@webpqc/hybridkem";
 * import {
 *   createMlKem768Decapsulator,
 *   createMlKem768Encapsulator,
 *   deriveMlKem768KeyPair,
 * } from "@webpqc/mlkem";
 *
 * // MLKEM768-X25519: pk is 1216 octets in length, and sk 32.
 * const [pk, sk] = await generateHybridKemKeyPair(
 *   deriveMlKem768KeyPair,
 *   deriveX25519KeyPair,
 * );
 *
 * const encapsulator = await createHybridKemEncapsulator(
 *   pk,
 *   createMlKem768Encapsulator,
 *   createX25519Encapsulator,
 * );
 * const [ct, ssS] = await encapsulator.encap();
 *
 * const decapsulator = await createHybridKemDecapsulator(
 *   sk,
 *   createMlKem768Decapsulator,
 *   createX25519Decapsulator,
 * );
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export async function generateHybridKemKeyPair<
  O extends KemCreateOptions = KemCreateOptions,
>(
  derivePq: DeriveKemKeyPair,
  deriveT: DeriveTraditionalKeyPair<O>,
  opts?: O,
): Promise<[Uint8Array, Uint8Array]> {
  let seed: Uint8Array | undefined;
  try {
    seed = randomBytes(SEED_SIZE);
    return await deriveHybridKemKeyPair(seed, derivePq, deriveT, opts);
  } catch (e: unknown) {
    throw new HybridKemError(e);
  } finally {
    seed?.fill(0);
  }
}
