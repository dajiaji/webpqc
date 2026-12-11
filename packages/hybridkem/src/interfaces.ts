import type { WebCryptoOption } from "./native.ts";

/**
 * Options for the functions of a hybrid KEM, and for those of its components:
 * the function of the traditional component is given the same object, and the
 * one of the post-quantum component the `useWebCrypto` which the object has
 * itself, and nothing which it inherits.
 */
export interface KemCreateOptions {
  /**
   * Whether to use the runtime's Web Cryptography API:
   *
   * - `"auto"` (default): the hybrid KEM itself if the runtime has it, except
   *   where Node.js prints an `ExperimentalWarning`, and its components
   *   otherwise, each as its own package decides.
   * - `true`: the hybrid KEM itself if the runtime has it, and its components
   *   otherwise.
   * - `false`: never. The components which are written in TypeScript are
   *   used, and a component which is not is rejected: see
   *   {@link X25519CreateOptions.x25519}.
   */
  useWebCrypto?: WebCryptoOption;
}

/**
 * Options for `encap` of an encapsulator.
 */
export interface KemEncapOptions {
  /**
   * An optional seed for the deterministic encapsulation, which is for tests.
   * If omitted, fresh random values are used. Not delegated to the hybrid KEM
   * of the Web Cryptography API.
   *
   * For a hybrid KEM, it is the seed of the post-quantum component followed
   * by the one of the traditional component: 64 octets for MLKEM768-X25519,
   * 160 for MLKEM768-P256 and 80 for MLKEM1024-P384.
   */
  seed?: Uint8Array;
}

/**
 * What encapsulates with the public key which it holds: an encapsulator of
 * `@webpqc/mlkem`, for example.
 */
export interface KemEncapsulator {
  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  encap(opts?: KemEncapOptions): Promise<[Uint8Array, Uint8Array]>;
}

/**
 * What decapsulates with the private key which it holds: a decapsulator of
 * `@webpqc/mlkem`, for example.
 */
export interface KemDecapsulator {
  /** Decapsulates: returns sharedSecret. */
  decap(ct: Uint8Array): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `decap` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * The function of the post-quantum component which derives a key pair
 * [publicKey, privateKey] from a seed: `deriveMlKem768KeyPair` of
 * `@webpqc/mlkem`, for example.
 */
export type DeriveKemKeyPair = (
  seed: Uint8Array,
  opts?: KemCreateOptions,
) => Promise<[Uint8Array, Uint8Array]>;

/**
 * The function of the post-quantum component which creates an encapsulator
 * for a public key: `createMlKem768Encapsulator` of `@webpqc/mlkem`, for
 * example.
 */
export type CreateKemEncapsulator = (
  pk: Uint8Array,
  opts?: KemCreateOptions,
) => Promise<KemEncapsulator>;

/**
 * The function of the post-quantum component which creates a decapsulator
 * for a private key, which is the seed of the component:
 * `createMlKem768Decapsulator` of `@webpqc/mlkem`, for example.
 */
export type CreateKemDecapsulator = (
  sk: Uint8Array,
  opts?: KemCreateOptions,
) => Promise<KemDecapsulator>;

/**
 * A hybrid KEM: what its traditional component tells of the combination which
 * it belongs to. Sizes are in octets.
 *
 * It is the framework CG of draft-irtf-cfrg-hybrid-kems with SHAKE256 as the
 * PRG and SHA3-256 as the KDF, as every hybrid KEM of
 * draft-irtf-cfrg-concrete-hybrid-kems is.
 */
export interface HybridKemParams {
  /**
   * The name of the hybrid KEM: e.g. "MLKEM768-X25519". It is the name of the
   * algorithm in the Web Cryptography API, and the value of "alg" of a JWK.
   */
  readonly name: string;
  /** The label of the combiner, in ASCII. */
  readonly label: string;
  /** The seed of a key pair of the post-quantum component. */
  readonly pqSeedSize: number;
  /** The public key of the post-quantum component. */
  readonly pqPublicKeySize: number;
  /** The ciphertext of the post-quantum component. */
  readonly pqCiphertextSize: number;
  /** The seed of the deterministic encapsulation of the post-quantum component. */
  readonly pqEncapSeedSize: number;
  /**
   * The seed of a key pair of the traditional component, and the one of its
   * deterministic encapsulation.
   */
  readonly tSeedSize: number;
  /** The public key of the traditional component, and its ciphertext. */
  readonly tPublicKeySize: number;
  /**
   * The versions of Node.js whose Web Cryptography API has the hybrid KEM
   * without printing an `ExperimentalWarning`: [major, minor] of the first
   * such version of each major version, in ascending order. Every major
   * version after the last one is taken to be one. If omitted, there is
   * none, and `"auto"` leaves the hybrid KEM to its components on Node.js.
   */
  readonly node?: readonly (readonly [major: number, minor: number])[];
}

/**
 * What a function of a traditional component has besides being called: the
 * hybrid KEM which the component makes.
 */
export interface HybridKemComponent {
  /** The hybrid KEM which the component belongs to. */
  readonly hybrid: HybridKemParams;
}

/**
 * A decapsulator of a traditional component, which also tells the public key
 * of its private key: the combiner of the hybrid KEM takes it.
 */
export interface TraditionalDecapsulator extends KemDecapsulator {
  /** The public key of the private key which the instance holds. */
  readonly publicKey: Uint8Array;
}

/**
 * The function of a traditional component which derives a key pair
 * [publicKey, privateKey] from a seed: {@link deriveX25519KeyPair}, for
 * example.
 *
 * @typeParam O The options which the function takes.
 */
export type DeriveTraditionalKeyPair<
  O extends KemCreateOptions = KemCreateOptions,
> =
  & ((seed: Uint8Array, opts?: O) => Promise<[Uint8Array, Uint8Array]>)
  & HybridKemComponent;

/**
 * The function of a traditional component which creates an encapsulator for
 * a public key: {@link createX25519Encapsulator}, for example.
 *
 * @typeParam O The options which the function takes.
 */
export type CreateTraditionalEncapsulator<
  O extends KemCreateOptions = KemCreateOptions,
> =
  & ((pk: Uint8Array, opts?: O) => Promise<KemEncapsulator>)
  & HybridKemComponent;

/**
 * The function of a traditional component which creates a decapsulator for a
 * seed: {@link createX25519Decapsulator}, for example.
 *
 * @typeParam O The options which the function takes.
 */
export type CreateTraditionalDecapsulator<
  O extends KemCreateOptions = KemCreateOptions,
> =
  & ((seed: Uint8Array, opts?: O) => Promise<TraditionalDecapsulator>)
  & HybridKemComponent;

/**
 * Interface for encapsulation of a hybrid KEM with the public key which the
 * instance holds.
 *
 * Use {@link createHybridKemEncapsulator} to create instances that implement
 * this interface.
 */
export interface HybridKemEncapsulatorInterface extends KemEncapsulator {
  /**
   * The name of the hybrid KEM: e.g. "MLKEM768-X25519". It is the name of the
   * algorithm in the Web Cryptography API, and the value of "alg" of a JWK.
   */
  readonly alg: string;
}

/**
 * Interface for decapsulation of a hybrid KEM with the private key which the
 * instance holds.
 *
 * Use {@link createHybridKemDecapsulator} to create instances that implement
 * this interface.
 */
export interface HybridKemDecapsulatorInterface extends KemDecapsulator {
  /**
   * The name of the hybrid KEM: e.g. "MLKEM768-X25519". It is the name of the
   * algorithm in the Web Cryptography API, and the value of "alg" of a JWK.
   */
  readonly alg: string;
}
