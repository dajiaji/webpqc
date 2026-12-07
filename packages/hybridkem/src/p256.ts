import {
  createEcdhDecapsulator,
  createEcdhEncapsulator,
  type Curve,
  deriveEcdhKeyPair,
} from "./ecdh.ts";
import type {
  CreateTraditionalDecapsulator,
  CreateTraditionalEncapsulator,
  DeriveTraditionalKeyPair,
  KemCreateOptions,
  KemEncapsulator,
  TraditionalDecapsulator,
} from "./interfaces.ts";
import { MLKEM768_P256 } from "./params.ts";

const CURVE: Curve = {
  name: "P-256",
  seedSize: 128,
  order: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
  // PrivateKeyInfo (RFC 5958) of ECPrivateKey (RFC 5915) without the
  // parameters and the public key.
  pkcs8:
    "3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420",
  base: "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
};

/**
 * Derives a key pair of ECDH with P-256 as the traditional component of
 * MLKEM768-P256: pass it to {@link deriveHybridKemKeyPair} or
 * {@link generateHybridKemKeyPair}, with `deriveMlKem768KeyPair` of
 * `@webpqc/mlkem`.
 *
 * It uses ECDH of the Web Cryptography API, and rejects where
 * `useWebCrypto` is false: there is no implementation in TypeScript.
 *
 * It is a component of the hybrid KEM, and not a KEM to use by itself: what
 * it encapsulates is the output of ECDH as it is.
 *
 * @param seed A 128-octet seed, which the scalar is taken from.
 * @param opts Options: see {@link KemCreateOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey]:
 *   the point in the uncompressed form (65 octets), and the scalar
 *   (32 octets).
 * @throws {HybridKemError} If the seed is not valid, or ECDH is not
 *   available.
 */
export const deriveP256KeyPair: DeriveTraditionalKeyPair =
  /* @__PURE__ */ Object.assign(
    (
      seed: Uint8Array,
      opts?: KemCreateOptions,
    ): Promise<[Uint8Array, Uint8Array]> =>
      deriveEcdhKeyPair(CURVE, seed, opts),
    { hybrid: MLKEM768_P256 },
  );

/**
 * Creates an encapsulator of ECDH with P-256 as the traditional component
 * of MLKEM768-P256: pass it to {@link createHybridKemEncapsulator}, with
 * `createMlKem768Encapsulator` of `@webpqc/mlkem`.
 *
 * It uses ECDH of the Web Cryptography API, and rejects where
 * `useWebCrypto` is false: there is no implementation in TypeScript.
 *
 * It is a component of the hybrid KEM, and not a KEM to use by itself: what
 * it encapsulates is the output of ECDH as it is.
 *
 * @param pk A public key: a point in the uncompressed form (65 octets).
 *   One which is not on the curve is rejected here or by `encap`, as the
 *   runtime does.
 * @param opts Options: see {@link KemCreateOptions}.
 * @returns A promise that resolves to an encapsulator, whose ciphertext is
 *   65 octets in length and whose shared secret is 32.
 * @throws {HybridKemError} If the public key is not valid, or ECDH is not
 *   available.
 */
export const createP256Encapsulator: CreateTraditionalEncapsulator =
  /* @__PURE__ */ Object.assign(
    (pk: Uint8Array, opts?: KemCreateOptions): Promise<KemEncapsulator> =>
      createEcdhEncapsulator(CURVE, pk, opts),
    { hybrid: MLKEM768_P256 },
  );

/**
 * Creates a decapsulator of ECDH with P-256 as the traditional component
 * of MLKEM768-P256: pass it to {@link createHybridKemDecapsulator}, with
 * `createMlKem768Decapsulator` of `@webpqc/mlkem`.
 *
 * It uses ECDH of the Web Cryptography API, and rejects where
 * `useWebCrypto` is false: there is no implementation in TypeScript.
 *
 * It is a component of the hybrid KEM, and not a KEM to use by itself: what
 * it decapsulates is the output of ECDH as it is.
 *
 * @param seed A 128-octet seed, which the scalar is taken from.
 * @param opts Options: see {@link KemCreateOptions}.
 * @returns A promise that resolves to a decapsulator, which has the public
 *   key of the seed.
 * @throws {HybridKemError} If the seed is not valid, or ECDH is not
 *   available.
 */
export const createP256Decapsulator: CreateTraditionalDecapsulator =
  /* @__PURE__ */ Object.assign(
    (
      seed: Uint8Array,
      opts?: KemCreateOptions,
    ): Promise<TraditionalDecapsulator> =>
      createEcdhDecapsulator(CURVE, seed, opts),
    { hybrid: MLKEM768_P256 },
  );
