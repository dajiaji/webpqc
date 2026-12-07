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
import { MLKEM1024_P384 } from "./params.ts";

const CURVE: Curve = {
  name: "P-384",
  seedSize: 48,
  order:
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
  // PrivateKeyInfo (RFC 5958) of ECPrivateKey (RFC 5915) without the
  // parameters and the public key.
  pkcs8: "304e020100301006072a8648ce3d020106052b81040022043730350201010430",
  base:
    "03aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
};

/**
 * Derives a key pair of ECDH with P-384 as the traditional component of
 * MLKEM1024-P384: pass it to {@link deriveHybridKemKeyPair} or
 * {@link generateHybridKemKeyPair}, with `deriveMlKem1024KeyPair` of
 * `@webpqc/mlkem`.
 *
 * It uses ECDH of the Web Cryptography API, and rejects where
 * `useWebCrypto` is false: there is no implementation in TypeScript.
 *
 * It is a component of the hybrid KEM, and not a KEM to use by itself: what
 * it encapsulates is the output of ECDH as it is.
 *
 * @param seed A 48-octet seed, which the scalar is taken from.
 * @param opts Options: see {@link KemCreateOptions}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey]:
 *   the point in the uncompressed form (97 octets), and the scalar
 *   (48 octets).
 * @throws {HybridKemError} If the seed is not valid, or ECDH is not
 *   available.
 */
export const deriveP384KeyPair: DeriveTraditionalKeyPair =
  /* @__PURE__ */ Object.assign(
    (
      seed: Uint8Array,
      opts?: KemCreateOptions,
    ): Promise<[Uint8Array, Uint8Array]> =>
      deriveEcdhKeyPair(CURVE, seed, opts),
    { hybrid: MLKEM1024_P384 },
  );

/**
 * Creates an encapsulator of ECDH with P-384 as the traditional component
 * of MLKEM1024-P384: pass it to {@link createHybridKemEncapsulator}, with
 * `createMlKem1024Encapsulator` of `@webpqc/mlkem`.
 *
 * It uses ECDH of the Web Cryptography API, and rejects where
 * `useWebCrypto` is false: there is no implementation in TypeScript.
 *
 * It is a component of the hybrid KEM, and not a KEM to use by itself: what
 * it encapsulates is the output of ECDH as it is.
 *
 * @param pk A public key: a point in the uncompressed form (97 octets).
 *   One which is not on the curve is rejected here or by `encap`, as the
 *   runtime does.
 * @param opts Options: see {@link KemCreateOptions}.
 * @returns A promise that resolves to an encapsulator, whose ciphertext is
 *   97 octets in length and whose shared secret is 48.
 * @throws {HybridKemError} If the public key is not valid, or ECDH is not
 *   available.
 */
export const createP384Encapsulator: CreateTraditionalEncapsulator =
  /* @__PURE__ */ Object.assign(
    (pk: Uint8Array, opts?: KemCreateOptions): Promise<KemEncapsulator> =>
      createEcdhEncapsulator(CURVE, pk, opts),
    { hybrid: MLKEM1024_P384 },
  );

/**
 * Creates a decapsulator of ECDH with P-384 as the traditional component
 * of MLKEM1024-P384: pass it to {@link createHybridKemDecapsulator}, with
 * `createMlKem1024Decapsulator` of `@webpqc/mlkem`.
 *
 * It uses ECDH of the Web Cryptography API, and rejects where
 * `useWebCrypto` is false: there is no implementation in TypeScript.
 *
 * It is a component of the hybrid KEM, and not a KEM to use by itself: what
 * it decapsulates is the output of ECDH as it is.
 *
 * @param seed A 48-octet seed, which the scalar is taken from.
 * @param opts Options: see {@link KemCreateOptions}.
 * @returns A promise that resolves to a decapsulator, which has the public
 *   key of the seed.
 * @throws {HybridKemError} If the seed is not valid, or ECDH is not
 *   available.
 */
export const createP384Decapsulator: CreateTraditionalDecapsulator =
  /* @__PURE__ */ Object.assign(
    (
      seed: Uint8Array,
      opts?: KemCreateOptions,
    ): Promise<TraditionalDecapsulator> =>
      createEcdhDecapsulator(CURVE, seed, opts),
    { hybrid: MLKEM1024_P384 },
  );
