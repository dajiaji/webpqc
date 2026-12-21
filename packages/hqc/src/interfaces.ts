/** TypeScript fallback for key generation and derivation with one parameter set. */
export interface HqcKeyGenFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _generateKeyPair: () => Promise<[Uint8Array, Uint8Array]>;
  /** @internal */
  readonly _deriveKeyPair: (
    seed: Uint8Array,
  ) => Promise<[Uint8Array, Uint8Array]>;
}

/** Selects the implementation for key generation and derivation. */
export interface HqcKeyGenOptions {
  /** Supply the matching fallback. Without it the operation rejects. */
  fallback?: HqcKeyGenFallback;
  /** Always use the supplied fallback, even if native support becomes available. */
  forceFallback?: boolean;
}

/** TypeScript fallback for encapsulation with one parameter set. */
export interface HqcEncapFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _encapsulator: (pk: Uint8Array) => Promise<HqcEncapsulatorInterface>;
}

/** Selects the implementation for encapsulation. */
export interface HqcEncapsulatorOptions {
  /** Supply the matching fallback. Without it the operation rejects. */
  fallback?: HqcEncapFallback;
  /** Always use the supplied fallback, even if native support becomes available. */
  forceFallback?: boolean;
}

/** TypeScript fallback for decapsulation with one parameter set. */
export interface HqcDecapFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _decapsulator: (sk: Uint8Array) => Promise<HqcDecapsulatorInterface>;
  /** @internal */
  readonly _generateDecapsulator: () => Promise<
    [Uint8Array, HqcDecapsulatorInterface]
  >;
}

/** Selects the implementation for decapsulation. */
export interface HqcDecapsulatorOptions {
  /** Supply the matching fallback. Without it the operation rejects. */
  fallback?: HqcDecapFallback;
  /** Always use the supplied fallback, even if native support becomes available. */
  forceFallback?: boolean;
}

/**
 * Options for {@link HqcEncapsulatorInterface.encap}.
 */
export interface HqcEncapOptions {
  /**
   * An optional seed `m || salt` for the deterministic encapsulation, where
   * `m` is a message of 16 (HQC-1), 24 (HQC-3) or 32 (HQC-5) octets and
   * `salt` is 16 octets: 32, 40 or 48 octets in all. If omitted, fresh
   * random values are used.
   *
   * It is for test vectors, and for a protocol which derives it from a
   * secret. The seed is as secret as the shared secret, which it determines
   * with the public key, and must not be used again: a recipient learns `m`,
   * and the ciphertext has `salt`, so that a recipient of one encapsulation
   * computes the shared secret of every other one of the same seed.
   *
   * It is read only if the options have it themselves: an inherited `seed`
   * is ignored.
   */
  seed?: Uint8Array;
}

/**
 * Interface for encapsulation of HQC with the public key which the instance
 * holds.
 *
 * Use the async factory functions {@link createHqc1Encapsulator},
 * {@link createHqc3Encapsulator}, or {@link createHqc5Encapsulator} to
 * create instances that implement this interface.
 */
export interface HqcEncapsulatorInterface {
  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  encap(opts?: HqcEncapOptions): Promise<[Uint8Array, Uint8Array]>;
}

/**
 * Interface for decapsulation of HQC with the private key which the
 * instance holds.
 *
 * Use the async factory functions {@link createHqc1Decapsulator},
 * {@link createHqc3Decapsulator}, or {@link createHqc5Decapsulator} to
 * create instances that implement this interface, or
 * {@link generateHqc3Decapsulator} and the like for a key pair which is used
 * once.
 */
export interface HqcDecapsulatorInterface {
  /**
   * Decapsulates: returns sharedSecret. For an invalid ciphertext of the
   * correct length, it is a pseudorandom value (implicit rejection).
   */
  decap(ct: Uint8Array): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `decap` rejects after
   * this.
   */
  destroy(): void;
}
