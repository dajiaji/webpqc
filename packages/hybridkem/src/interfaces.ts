/**
 * Options for `encap` of an encapsulator.
 */
export interface KemEncapOptions {
  /**
   * An optional seed for the deterministic encapsulation, which is for tests.
   * If omitted, fresh random values are used. The Web Cryptography API cannot
   * be given one: an encapsulator of a hybrid KEM needs its option `fallback`
   * for it.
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
 *
 * @typeParam O The options which the function takes, if any.
 */
export type DeriveKemKeyPair<O = never> = (
  seed: Uint8Array,
  opts?: O,
) => Promise<[Uint8Array, Uint8Array]>;

/**
 * The function of the post-quantum component which creates an encapsulator
 * for a public key: `createMlKem768Encapsulator` of `@webpqc/mlkem`, for
 * example.
 *
 * @typeParam O The options which the function takes, if any.
 */
export type CreateKemEncapsulator<O = never> = (
  pk: Uint8Array,
  opts?: O,
) => Promise<KemEncapsulator>;

/**
 * The function of the post-quantum component which creates a decapsulator
 * for a private key, which is the seed of the component:
 * `createMlKem768Decapsulator` of `@webpqc/mlkem`, for example.
 *
 * @typeParam O The options which the function takes, if any.
 */
export type CreateKemDecapsulator<O = never> = (
  sk: Uint8Array,
  opts?: O,
) => Promise<KemDecapsulator>;

/**
 * A hybrid KEM: what its functions, and those of its traditional component,
 * tell of the combination. Sizes are in octets.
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
   * none. A function which is given a `fallback` uses it where Node.js would
   * print the warning.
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
 * @typeParam O The options which the function takes, if any.
 */
export type DeriveTraditionalKeyPair<O = never> =
  & ((seed: Uint8Array, opts?: O) => Promise<[Uint8Array, Uint8Array]>)
  & HybridKemComponent;

/**
 * The function of a traditional component which creates an encapsulator for
 * a public key: {@link createX25519Encapsulator}, for example.
 *
 * @typeParam O The options which the function takes, if any.
 */
export type CreateTraditionalEncapsulator<O = never> =
  & ((pk: Uint8Array, opts?: O) => Promise<KemEncapsulator>)
  & HybridKemComponent;

/**
 * The function of a traditional component which creates a decapsulator for a
 * seed: {@link createX25519Decapsulator}, for example.
 *
 * @typeParam O The options which the function takes, if any.
 */
export type CreateTraditionalDecapsulator<O = never> =
  & ((seed: Uint8Array, opts?: O) => Promise<TraditionalDecapsulator>)
  & HybridKemComponent;

/**
 * Interface for encapsulation of a hybrid KEM with the public key which the
 * instance holds.
 *
 * Use the function of the hybrid KEM, e.g.
 * {@link createMlKem768X25519Encapsulator}, to create instances that
 * implement this interface.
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
 * Use the function of the hybrid KEM, e.g.
 * {@link createMlKem768X25519Decapsulator}, to create instances that
 * implement this interface.
 */
export interface HybridKemDecapsulatorInterface extends KemDecapsulator {
  /**
   * The name of the hybrid KEM: e.g. "MLKEM768-X25519". It is the name of the
   * algorithm in the Web Cryptography API, and the value of "alg" of a JWK.
   */
  readonly alg: string;
}

/**
 * The options of the functions of the two components of a hybrid KEM, which
 * {@link hybridKemKeyGen}, {@link hybridKemEncap} and {@link hybridKemDecap}
 * give them.
 *
 * @typeParam P The options of the function of the post-quantum component.
 * @typeParam T The options of the function of the traditional component.
 */
export interface HybridKemComponentOptions<P = never, T = never> {
  /**
   * The options of the function of the post-quantum component: e.g.
   * `{ fallback: mlKem768Encap }` for `createMlKem768Encapsulator` of
   * `@webpqc/mlkem`.
   */
  pq?: P;
  /**
   * The options of the function of the traditional component: e.g.
   * `{ fallback: x25519 }` for {@link createX25519Encapsulator}.
   */
  t?: T;
}

/**
 * Key generation of a hybrid KEM by its components, which
 * {@link hybridKemKeyGen} makes: pass it as the option `fallback` of the
 * functions which generate and derive a key pair of the hybrid KEM.
 *
 * It is a value to pass, not something to call.
 */
export interface HybridKemKeyGenFallback {
  /** The name of the hybrid KEM: e.g. "MLKEM768-X25519". */
  readonly alg: string;
  /** @internal */
  _generateKeyPair(): Promise<[Uint8Array, Uint8Array]>;
  /** @internal */
  _deriveKeyPair(seed: Uint8Array): Promise<[Uint8Array, Uint8Array]>;
}

/**
 * Encapsulation of a hybrid KEM by its components, which
 * {@link hybridKemEncap} makes: pass it as the option `fallback` of the
 * function which creates an encapsulator of the hybrid KEM.
 *
 * It is a value to pass, not something to call.
 */
export interface HybridKemEncapFallback {
  /** The name of the hybrid KEM: e.g. "MLKEM768-X25519". */
  readonly alg: string;
  /** @internal */
  _encapsulator(pk: Uint8Array): Promise<HybridKemEncapsulatorInterface>;
}

/**
 * Decapsulation of a hybrid KEM by its components, which
 * {@link hybridKemDecap} makes: pass it as the option `fallback` of the
 * function which creates a decapsulator of the hybrid KEM.
 *
 * It is a value to pass, not something to call.
 */
export interface HybridKemDecapFallback {
  /** The name of the hybrid KEM: e.g. "MLKEM768-X25519". */
  readonly alg: string;
  /**
   * Reads `sk` before it returns: the caller erases it then.
   * @internal
   */
  _decapsulator(sk: Uint8Array): Promise<HybridKemDecapsulatorInterface>;
}

/**
 * Options for the functions which generate and derive a key pair of a
 * hybrid KEM.
 */
export interface HybridKemKeyGenOptions {
  /**
   * Key generation by the components of the hybrid KEM, which
   * {@link hybridKemKeyGen} makes. It is used where the runtime's Web
   * Cryptography API does not have the hybrid KEM, and where Node.js would
   * print an `ExperimentalWarning` for it. Without it, the function uses the
   * Web Cryptography API only, and rejects where that cannot do it.
   */
  fallback?: HybridKemKeyGenFallback;
  /**
   * If true, the `fallback` is used always, and the hybrid KEM of the Web
   * Cryptography API never. It needs the `fallback`, and it is not passed on
   * to the components, which have options of their own. Defaults to false.
   */
  forceFallback?: boolean;
}

/**
 * Options for the functions which create an encapsulator of a hybrid KEM.
 */
export interface HybridKemEncapsulatorOptions {
  /**
   * Encapsulation by the components of the hybrid KEM, which
   * {@link hybridKemEncap} makes. It is used where the runtime's Web
   * Cryptography API does not have the hybrid KEM or fails, where Node.js
   * would print an `ExperimentalWarning` for it, and for `encap` with a
   * seed. Without it, the encapsulator uses the Web Cryptography API only,
   * and rejects where that cannot do it.
   */
  fallback?: HybridKemEncapFallback;
  /**
   * If true, the `fallback` is used always, and the hybrid KEM of the Web
   * Cryptography API never. It needs the `fallback`, and it is not passed on
   * to the components, which have options of their own. Defaults to false.
   */
  forceFallback?: boolean;
}

/**
 * Options for the functions which create a decapsulator of a hybrid KEM.
 */
export interface HybridKemDecapsulatorOptions {
  /**
   * Decapsulation by the components of the hybrid KEM, which
   * {@link hybridKemDecap} makes. It is used where the runtime's Web
   * Cryptography API does not have the hybrid KEM, where Node.js would print
   * an `ExperimentalWarning` for it, and for a ciphertext which the Web
   * Cryptography API fails to decapsulate. Without it, the decapsulator uses
   * the Web Cryptography API only, rejects where that cannot do it, and does
   * not keep the private key in the memory of JavaScript.
   */
  fallback?: HybridKemDecapFallback;
  /**
   * If true, the `fallback` is used always, and the hybrid KEM of the Web
   * Cryptography API never. It needs the `fallback`, and it is not passed on
   * to the components, which have options of their own. Defaults to false.
   */
  forceFallback?: boolean;
}
