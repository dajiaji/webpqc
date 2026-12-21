/** TypeScript fallback for key generation with one parameter set. */
export interface SlhDsaKeyGenFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _generateKeyPair: () => Promise<[Uint8Array, Uint8Array]>;
}

/** Selects the implementation. Without a fallback only Web Crypto is used. */
export interface SlhDsaKeyGenOptions {
  /** Use this implementation when the runtime cannot perform the operation. */
  fallback?: SlhDsaKeyGenFallback;
  /** Always use the supplied fallback. */
  forceFallback?: boolean;
}

/** TypeScript fallback for signing with one parameter set. */
export interface SlhDsaSignFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _signer: (key: Uint8Array) => SlhDsaSignerInterface;
  /** Checks the first native signature against the embedded public key. @internal */
  readonly _check: (pk: Uint8Array) => SlhDsaVerifierInterface;
}

/** Selects the implementation. Without a fallback only Web Crypto is used. */
export interface SlhDsaSignerOptions {
  /** Use this implementation when the runtime cannot perform the operation. */
  fallback?: SlhDsaSignFallback;
  /** Always use the supplied fallback. */
  forceFallback?: boolean;
}

/** TypeScript fallback for verification with one parameter set. */
export interface SlhDsaVerifyFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _verifier: (key: Uint8Array) => SlhDsaVerifierInterface;
}

/** Selects the implementation. Without a fallback only Web Crypto is used. */
export interface SlhDsaVerifierOptions {
  /** Use this implementation when the runtime cannot perform the operation. */
  fallback?: SlhDsaVerifyFallback;
  /** Always use the supplied fallback. */
  forceFallback?: boolean;
}

/**
 * Options for {@link SlhDsaSignerInterface.sign}.
 */
export interface SlhDsaSignOptions {
  /** A context string of at most 255 octets. Defaults to the empty string. */
  context?: Uint8Array;
  /**
   * An optional n-octet value (`addrnd` in FIPS 205) for the signature
   * generation, where n is 16, 24 or 32 for the parameter sets of the
   * security category 1, 3 or 5. If omitted, a fresh random value is used
   * (the hedged variant). Requires a signing fallback.
   */
  seed?: Uint8Array;
  /**
   * If true, no randomness is used: the deterministic variant of FIPS 205.
   * It cannot be combined with `seed`. Requires a signing fallback.
   */
  deterministic?: boolean;
}

/**
 * Options for {@link SlhDsaVerifierInterface.verify}.
 */
export interface SlhDsaVerifyOptions {
  /**
   * The context string the signature was generated with. Defaults to the
   * empty string.
   */
  context?: Uint8Array;
}

/**
 * Interface for signing of SLH-DSA with the private key which the instance
 * holds.
 *
 * Use one of the async factory functions, e.g.
 * {@link createSlhDsaShake128sSigner}, to create instances that implement
 * this interface.
 */
export interface SlhDsaSignerInterface {
  /**
   * The name of the algorithm, which is the one of the parameter set: e.g.
   * "SLH-DSA-SHAKE-128s". It is the name of the algorithm in the Web
   * Cryptography API.
   */
  readonly alg: string;
  /** Signs a message: returns signature. */
  sign(msg: Uint8Array, opts?: SlhDsaSignOptions): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `sign` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * Interface for verification of SLH-DSA with the public key which the
 * instance holds.
 *
 * Use one of the async factory functions, e.g.
 * {@link createSlhDsaShake128sVerifier}, to create instances that implement
 * this interface. An application which only verifies signatures does not
 * bundle the code for signing.
 */
export interface SlhDsaVerifierInterface {
  /**
   * The name of the algorithm, which is the one of the parameter set: e.g.
   * "SLH-DSA-SHAKE-128s". It is the name of the algorithm in the Web
   * Cryptography API.
   */
  readonly alg: string;
  /** Verifies a signature: resolves to true if the signature is valid. */
  verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): Promise<boolean>;
}
