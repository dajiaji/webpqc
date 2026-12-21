/** TypeScript fallback for key generation and derivation with one parameter set. */
export interface FnDsaKeyGenFallback {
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
export interface FnDsaKeyGenOptions {
  /** Supply the matching fallback. Without it the operation rejects. */
  fallback?: FnDsaKeyGenFallback;
  /** Always use the supplied fallback, even if native support becomes available. */
  forceFallback?: boolean;
}

/** TypeScript fallback for signing with one parameter set. */
export interface FnDsaSignFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _signer: (sk: Uint8Array) => Promise<FnDsaSignerInterface>;
}

/** Selects the implementation for signing. */
export interface FnDsaSignerOptions {
  /** Supply the matching fallback. Without it the operation rejects. */
  fallback?: FnDsaSignFallback;
  /** Always use the supplied fallback, even if native support becomes available. */
  forceFallback?: boolean;
}

/** TypeScript fallback for verification with one parameter set. */
export interface FnDsaVerifyFallback {
  /** Name of the parameter set. */
  readonly alg: string;
  /** @internal */
  readonly _verifier: (pk: Uint8Array) => Promise<FnDsaVerifierInterface>;
}

/** Selects the implementation for verification. */
export interface FnDsaVerifierOptions {
  /** Supply the matching fallback. Without it the operation rejects. */
  fallback?: FnDsaVerifyFallback;
  /** Always use the supplied fallback, even if native support becomes available. */
  forceFallback?: boolean;
}

/**
 * Interface for signing of FN-DSA with the private key which the instance
 * holds.
 *
 * Use the async factory functions {@link createFnDsa512Signer} or
 * {@link createFnDsa1024Signer} to create instances that implement this
 * interface.
 */
export interface FnDsaSignerInterface {
  /** The name of the parameter set. */
  readonly alg: string;
  /**
   * Signs a message: returns signature. The signature is randomized: signing
   * the same message again gives another signature.
   */
  sign(msg: Uint8Array): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `sign` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * Interface for verification of FN-DSA with the public key which the
 * instance holds.
 *
 * Use the async factory functions {@link createFnDsa512Verifier} or
 * {@link createFnDsa1024Verifier} to create instances that implement this
 * interface. An application which only verifies signatures does not bundle
 * the code for key generation and signing.
 */
export interface FnDsaVerifierInterface {
  /** The name of the parameter set. */
  readonly alg: string;
  /** Verifies a signature: resolves to true if the signature is valid. */
  verify(sig: Uint8Array, msg: Uint8Array): Promise<boolean>;
}
