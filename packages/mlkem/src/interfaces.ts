/**
 * The key generation of a parameter set of ML-KEM in TypeScript, which is
 * given as the option `fallback` of key generation: {@link mlKem512KeyGen},
 * {@link mlKem768KeyGen} or {@link mlKem1024KeyGen}.
 *
 * It is a value to pass, and not something to call: its members other than
 * `alg` are not a part of the API.
 */
export interface MlKemKeyGenFallback {
  /** The name of the parameter set: e.g. "ML-KEM-768". */
  readonly alg: string;
  /** @internal */
  readonly _generateKeyPair: () => Promise<[Uint8Array, Uint8Array]>;
  /** @internal */
  readonly _deriveKeyPair: (
    seed: Uint8Array,
  ) => Promise<[Uint8Array, Uint8Array]>;
}

/**
 * The encapsulation of a parameter set of ML-KEM in TypeScript, which is
 * given as the option `fallback` of an encapsulator: {@link mlKem512Encap},
 * {@link mlKem768Encap} or {@link mlKem1024Encap}.
 *
 * It is a value to pass, and not something to call: its members other than
 * `alg` are not a part of the API.
 */
export interface MlKemEncapFallback {
  /** The name of the parameter set: e.g. "ML-KEM-768". */
  readonly alg: string;
  /** @internal */
  readonly _encapsulator: (
    pk: Uint8Array,
  ) => Promise<MlKemEncapsulatorInterface>;
}

/**
 * The decapsulation of a parameter set of ML-KEM in TypeScript, which is
 * given as the option `fallback` of a decapsulator: {@link mlKem512Decap},
 * {@link mlKem768Decap} or {@link mlKem1024Decap}.
 *
 * It is a value to pass, and not something to call: its members other than
 * `alg` are not a part of the API.
 */
export interface MlKemDecapFallback {
  /** The name of the parameter set: e.g. "ML-KEM-768". */
  readonly alg: string;
  /** @internal */
  readonly _decapsulator: (
    sk: Uint8Array,
  ) => Promise<MlKemDecapsulatorInterface>;
  /** @internal */
  readonly _generateDecapsulator: () => Promise<
    [Uint8Array, MlKemDecapsulatorInterface]
  >;
}

/**
 * Options for key generation: {@link generateMlKem768KeyPair},
 * {@link deriveMlKem768KeyPair} and the like.
 *
 * An option is read only if the options have it themselves: an inherited
 * one is ignored.
 */
export interface MlKemKeyGenOptions {
  /**
   * The key generation in TypeScript, of the same parameter set:
   * {@link mlKem768KeyGen} for ML-KEM-768, for example. It generates the key
   * pair where the runtime's Web Cryptography API cannot: without it, the
   * call rejects there.
   *
   * With it, the Web Cryptography API is not used where Node.js prints an
   * `ExperimentalWarning` for it: before 24.23 and 26.12, and for ML-KEM-512.
   */
  fallback?: MlKemKeyGenFallback;
  /**
   * Whether to use `fallback` always, and the Web Cryptography API never.
   * Defaults to `false`. `true` needs `fallback`.
   */
  forceFallback?: boolean;
}

/**
 * Options for the factory functions of an encapsulator, such as
 * {@link createMlKem768Encapsulator}.
 *
 * An option is read only if the options have it themselves: an inherited
 * one is ignored.
 */
export interface MlKemEncapsulatorOptions {
  /**
   * The encapsulation in TypeScript, of the same parameter set:
   * {@link mlKem768Encap} for ML-KEM-768, for example. It encapsulates where
   * the runtime's Web Cryptography API cannot: where the runtime does not
   * have the parameter set, where it fails, and with a `seed`. Without it,
   * the call rejects there.
   *
   * With it, the Web Cryptography API is not used where Node.js prints an
   * `ExperimentalWarning` for it: before 24.23 and 26.12, and for ML-KEM-512.
   */
  fallback?: MlKemEncapFallback;
  /**
   * Whether to use `fallback` always, and the Web Cryptography API never.
   * Defaults to `false`. `true` needs `fallback`.
   */
  forceFallback?: boolean;
}

/**
 * Options for the factory functions of a decapsulator, such as
 * {@link createMlKem768Decapsulator} and {@link generateMlKem768Decapsulator}.
 *
 * An option is read only if the options have it themselves: an inherited
 * one is ignored.
 */
export interface MlKemDecapsulatorOptions {
  /**
   * The decapsulation in TypeScript, of the same parameter set:
   * {@link mlKem768Decap} for ML-KEM-768, for example. It decapsulates where
   * the runtime's Web Cryptography API cannot: where the runtime does not
   * have the parameter set, where it fails, and with a private key in the
   * expanded form. Without it, the call rejects there.
   *
   * With it, the Web Cryptography API is not used where Node.js prints an
   * `ExperimentalWarning` for it: before 24.23 and 26.12, and for ML-KEM-512.
   */
  fallback?: MlKemDecapFallback;
  /**
   * Whether to use `fallback` always, and the Web Cryptography API never.
   * Defaults to `false`. `true` needs `fallback`.
   */
  forceFallback?: boolean;
}

/**
 * Options for {@link MlKemEncapsulatorInterface.encap}.
 */
export interface MlKemEncapOptions {
  /**
   * An optional 32-octet seed (`m` in FIPS 203) for the deterministic
   * encapsulation. If omitted, a fresh random value is used. The Web
   * Cryptography API cannot be given one: it needs the option `fallback` of
   * the encapsulator, and `encap` rejects without.
   *
   * It is for test vectors, and for a protocol which derives it from a
   * secret. The seed is as secret as the shared secret, which it determines
   * with the public key, and must not be used again: a recipient learns it,
   * and so computes the shared secret of every other encapsulation of the
   * same seed.
   *
   * It is read only if the options have it themselves: an inherited `seed`
   * is ignored.
   */
  seed?: Uint8Array;
}

/**
 * Interface for encapsulation of ML-KEM with the public key which the
 * instance holds.
 *
 * Use the async factory functions {@link createMlKem512Encapsulator},
 * {@link createMlKem768Encapsulator}, or {@link createMlKem1024Encapsulator}
 * to create instances that implement this interface.
 */
export interface MlKemEncapsulatorInterface {
  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  encap(opts?: MlKemEncapOptions): Promise<[Uint8Array, Uint8Array]>;
}

/**
 * Interface for decapsulation of ML-KEM with the private key which the
 * instance holds.
 *
 * Use the async factory functions {@link createMlKem512Decapsulator},
 * {@link createMlKem768Decapsulator}, or {@link createMlKem1024Decapsulator}
 * to create instances that implement this interface, or
 * {@link generateMlKem768Decapsulator} and the like for a key pair which is
 * used once.
 */
export interface MlKemDecapsulatorInterface {
  /** Decapsulates: returns sharedSecret. */
  decap(ct: Uint8Array): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `decap` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * Interface for synchronous ML-KEM operations which take the keys.
 *
 * @deprecated Use {@link MlKemEncapsulatorInterface} and
 * {@link MlKemDecapsulatorInterface} instead. This interface will be removed
 * in 4.0.0, with {@link createMlKem512}, {@link createMlKem768} and
 * {@link createMlKem1024}, which create instances that implement it.
 */
export interface MlKemInterface {
  /** Generates a keypair [publicKey, privateKey]. */
  generateKeyPair(): [Uint8Array, Uint8Array];
  /** Derives a keypair [publicKey, privateKey] deterministically from a 64-octet seed. */
  deriveKeyPair(seed: Uint8Array): [Uint8Array, Uint8Array];
  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  encap(pk: Uint8Array, seed?: Uint8Array): [Uint8Array, Uint8Array];
  /** Decapsulates: returns sharedSecret. */
  decap(ct: Uint8Array, sk: Uint8Array): Uint8Array;
}
