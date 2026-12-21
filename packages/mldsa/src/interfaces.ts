/** TypeScript fallback for key generation with one parameter set. */
export interface MlDsaKeyGenFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _generateKeyPair: () => Promise<[Uint8Array, Uint8Array]>;
  /** @internal */
  readonly _deriveKeyPair: (
    seed: Uint8Array,
  ) => Promise<[Uint8Array, Uint8Array]>;
}

/** Selects the implementation. Without a fallback only Web Crypto is used. */
export interface MlDsaKeyGenOptions {
  /** Use this implementation when the runtime cannot perform the operation. */
  fallback?: MlDsaKeyGenFallback;
  /** Always use the supplied fallback. */
  forceFallback?: boolean;
}

/** TypeScript fallback for signing with one parameter set. */
export interface MlDsaSignFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _signer: (key: Uint8Array) => MlDsaSignerInterface;
}

/** Selects the implementation. Without a fallback only Web Crypto is used. */
export interface MlDsaSignerOptions {
  /** Use this implementation when the runtime cannot perform the operation. */
  fallback?: MlDsaSignFallback;
  /** Always use the supplied fallback. */
  forceFallback?: boolean;
}

/** TypeScript fallback for verification with one parameter set. */
export interface MlDsaVerifyFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _verifier: (key: Uint8Array) => MlDsaVerifierInterface;
}

/** Selects the implementation. Without a fallback only Web Crypto is used. */
export interface MlDsaVerifierOptions {
  /** Use this implementation when the runtime cannot perform the operation. */
  fallback?: MlDsaVerifyFallback;
  /** Always use the supplied fallback. */
  forceFallback?: boolean;
}

/**
 * Options for {@link MlDsaSignerInterface.sign}.
 */
export interface MlDsaSignOptions {
  /**
   * A context string of at most 255 octets. Defaults to the empty string.
   * On Deno, a non-empty context requires a signing fallback.
   */
  context?: Uint8Array;
  /**
   * An optional 32-octet seed (`rnd` in FIPS 204) for the signature
   * generation. If omitted, a fresh random value is used (the hedged variant).
   * Passing 32 zero octets gives the deterministic variant. Requires a signing fallback.
   */
  seed?: Uint8Array;
}

/**
 * Options for {@link MlDsaVerifierInterface.verify}.
 */
export interface MlDsaVerifyOptions {
  /**
   * The context string the signature was generated with.
   * On Deno, a non-empty context requires a verification fallback.
   */
  context?: Uint8Array;
}

/**
 * Interface for signing of ML-DSA with the private key which the instance
 * holds.
 *
 * Use the async factory functions {@link createMlDsa44Signer},
 * {@link createMlDsa65Signer}, or {@link createMlDsa87Signer} to create
 * instances that implement this interface.
 */
export interface MlDsaSignerInterface {
  /**
   * The name of the algorithm, which is the one of the parameter set: e.g.
   * "ML-DSA-65". It is the name of the algorithm in the Web Cryptography API,
   * and the value of "alg" in JOSE (RFC 9964).
   */
  readonly alg: string;
  /** Signs a message: returns signature. */
  sign(msg: Uint8Array, opts?: MlDsaSignOptions): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `sign` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * Interface for verification of ML-DSA with the public key which the
 * instance holds.
 *
 * Use the async factory functions {@link createMlDsa44Verifier},
 * {@link createMlDsa65Verifier}, or {@link createMlDsa87Verifier} to create
 * instances that implement this interface. An application which only
 * verifies signatures does not bundle the code for signing.
 */
export interface MlDsaVerifierInterface {
  /**
   * The name of the algorithm, which is the one of the parameter set: e.g.
   * "ML-DSA-65". It is the name of the algorithm in the Web Cryptography API,
   * and the value of "alg" in JOSE (RFC 9964).
   */
  readonly alg: string;
  /** Verifies a signature: resolves to true if the signature is valid. */
  verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: MlDsaVerifyOptions,
  ): Promise<boolean>;
}
