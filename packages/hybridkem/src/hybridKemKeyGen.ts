import { HybridKemError } from "./errors.ts";
import { expandSeed } from "./hash.ts";
import type {
  DeriveKemKeyPair,
  DeriveTraditionalKeyPair,
  HybridKemComponentOptions,
  HybridKemKeyGenFallback,
} from "./interfaces.ts";
import { SEED_SIZE } from "./params.ts";
import {
  type Components,
  componentsOf,
  concat,
  copyOf,
  randomBytes,
} from "./utils.ts";

/**
 * Derives a key pair of a hybrid KEM from a 32-octet seed by its components
 * (DeriveKeyPair of draft-irtf-cfrg-hybrid-kems, Section 5.5). The private
 * key is a copy of the seed, as the seed is the private key, and the public
 * key is the one of the post-quantum component followed by the one of the
 * traditional component.
 */
async function derive<P, T>(
  { p, pqOpts, tOpts }: Components<P, T>,
  seed: Uint8Array,
  derivePq: DeriveKemKeyPair<P>,
  deriveT: DeriveTraditionalKeyPair<T>,
): Promise<[Uint8Array, Uint8Array]> {
  let sk: Uint8Array | undefined;
  let expanded: Uint8Array | undefined;
  try {
    sk = copyOf(seed, SEED_SIZE, "seed");
    expanded = expandSeed(sk, p.pqSeedSize + p.tSeedSize);
    const [pkPq, skPq] = await derivePq(
      expanded.subarray(0, p.pqSeedSize),
      pqOpts,
    );
    // The private key of a component is not what the hybrid KEM keeps.
    skPq.fill(0);
    const [pkT, skT] = await deriveT(expanded.subarray(p.pqSeedSize), tOpts);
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
 * Key generation of a hybrid KEM by its components: the value of the option
 * `fallback` of the functions which generate and derive a key pair of the
 * hybrid KEM, e.g. {@link generateMlKem768X25519KeyPair} and
 * {@link deriveMlKem768X25519KeyPair}.
 *
 * The hybrid KEM is the one of the traditional component: MLKEM768-X25519
 * for {@link deriveX25519KeyPair}, MLKEM768-P256 for
 * {@link deriveP256KeyPair}, and MLKEM1024-P384 for {@link deriveP384KeyPair}.
 * A key pair is derived from a seed, which SHAKE256 expands into the seeds
 * of the components.
 *
 * @param derivePq The function of the post-quantum component which derives
 *   a key pair: `deriveMlKem768KeyPair` or `deriveMlKem1024KeyPair` of
 *   `@webpqc/mlkem`.
 * @param deriveT The function of the traditional component which derives a
 *   key pair.
 * @param opts The options of the functions of the components: see
 *   {@link HybridKemComponentOptions}.
 * @returns The value to pass as the option `fallback`.
 * @throws {HybridKemError} If a function of a component is not valid.
 *
 * @example
 *
 * ```ts
 * import {
 *   deriveX25519KeyPair,
 *   generateMlKem768X25519KeyPair,
 *   hybridKemKeyGen,
 *   x25519,
 * } from "@webpqc/hybridkem";
 * import { deriveMlKem768KeyPair, mlKem768KeyGen } from "@webpqc/mlkem";
 *
 * // MLKEM768-X25519 of the Web Cryptography API, and its components where
 * // the runtime does not have it: ML-KEM-768 and X25519 of the Web
 * // Cryptography API, and those in TypeScript where it has neither.
 * const [pk, sk] = await generateMlKem768X25519KeyPair({
 *   fallback: hybridKemKeyGen(deriveMlKem768KeyPair, deriveX25519KeyPair, {
 *     pq: { fallback: mlKem768KeyGen },
 *     t: { fallback: x25519 },
 *   }),
 * });
 * // pk is 1216 octets in length, and sk 32.
 * ```
 */
export function hybridKemKeyGen<P = never, T = never>(
  derivePq: DeriveKemKeyPair<P>,
  deriveT: DeriveTraditionalKeyPair<T>,
  opts?: HybridKemComponentOptions<P, T>,
): HybridKemKeyGenFallback {
  let c: Components<P, T>;
  try {
    c = componentsOf(derivePq, deriveT, opts);
  } catch (e: unknown) {
    throw new HybridKemError(e);
  }
  return {
    alg: c.p.name,
    _generateKeyPair: async () => {
      let seed: Uint8Array | undefined;
      try {
        seed = randomBytes(SEED_SIZE);
        return await derive(c, seed, derivePq, deriveT);
      } catch (e: unknown) {
        throw new HybridKemError(e);
      } finally {
        seed?.fill(0);
      }
    },
    _deriveKeyPair: (seed) => derive(c, seed, derivePq, deriveT),
  };
}
