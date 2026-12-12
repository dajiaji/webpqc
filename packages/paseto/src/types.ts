/**
 * Options for `encrypt` of a {@link PasetoEncryptor}: what is authenticated
 * together with the payload.
 */
export interface PasetoEncryptOptions {
  /**
   * The footer, which the token has after its payload, not encrypted: e.g.
   * the ID of the key, as `{"kid":"..."}` in UTF-8. Any octets, which are
   * authenticated as they are. A token has no footer by default, nor with an
   * empty one.
   */
  footer?: Uint8Array;
  /**
   * The implicit assertion: octets which the token does not have, but which
   * are authenticated with it, so that what reads the token has to give the
   * same ones. Defaults to none.
   */
  implicitAssertion?: Uint8Array;
}

/**
 * Options for `sign` of a {@link PasetoSigner}: the ones of
 * {@link PasetoEncryptOptions}.
 */
export type PasetoSignOptions = PasetoEncryptOptions;

/**
 * Options for `decrypt` of a {@link PasetoDecryptor}: what the token has to
 * be authenticated with, and the limit of what is read of it.
 */
export interface PasetoDecryptOptions {
  /**
   * What the footer of the token has to be: a token of another footer, or of
   * none, is rejected, and so is one which has a footer if this is empty. By
   * default, the footer is not compared with anything. It is authenticated
   * in any case, as it is in the token.
   */
  footer?: Uint8Array;
  /**
   * The implicit assertion which the token was made with. Defaults to none.
   */
  implicitAssertion?: Uint8Array;
  /**
   * The most characters which the token may have: a longer one is rejected
   * before anything is made out of it. A non-negative integer, or `Infinity`
   * for no limit. Defaults to 1,048,576 (1 MiB).
   */
  maxLength?: number;
}

/**
 * Options for `verify` of a {@link PasetoVerifier}: the ones of
 * {@link PasetoDecryptOptions}.
 */
export type PasetoVerifyOptions = PasetoDecryptOptions;

/**
 * What `decrypt` of a {@link PasetoDecryptor} resolves to for a token which
 * is authentic.
 */
export interface PasetoDecryptResult {
  /** The payload. */
  payload: Uint8Array;
  /** The footer of the token, which is empty if it has none. */
  footer: Uint8Array;
}

/**
 * What `verify` of a {@link PasetoVerifier} resolves to for a token whose
 * signature is valid.
 */
export type PasetoVerifyResult = PasetoDecryptResult;

/**
 * What makes the tokens of the purpose "local" of one version: it encrypts
 * and authenticates payloads with the symmetric key which it holds.
 *
 * Use {@link createV5Encryptor} or {@link createV6Encryptor} to create
 * instances that implement this interface.
 */
export interface PasetoEncryptor {
  /** The version of the tokens: e.g. "v5". */
  readonly version: string;
  /** The purpose of the tokens. */
  readonly purpose: "local";
  /**
   * Encrypts a payload of any octets with a fresh random nonce, and gives
   * the token.
   *
   * @throws {PasetoError} if an argument is not valid, or after `destroy()`.
   */
  encrypt(payload: Uint8Array, opts?: PasetoEncryptOptions): Promise<string>;
  /**
   * Erases the key which the instance holds, or gives it up where it cannot
   * be erased. `encrypt` rejects after this.
   */
  destroy(): void;
}

/**
 * What reads the tokens of the purpose "local" of one version: it
 * authenticates and decrypts them with the symmetric key which it holds.
 *
 * Use {@link createV5Decryptor} or {@link createV6Decryptor} to create
 * instances that implement this interface.
 */
export interface PasetoDecryptor {
  /** The version of the tokens: e.g. "v5". */
  readonly version: string;
  /** The purpose of the tokens. */
  readonly purpose: "local";
  /**
   * Decrypts a token, and gives its payload and its footer.
   *
   * @throws {PasetoError} if an argument is not valid, if the token is not
   *   one of the version and the purpose, or is not authentic, or after
   *   `destroy()`.
   */
  decrypt(
    token: string,
    opts?: PasetoDecryptOptions,
  ): Promise<PasetoDecryptResult>;
  /**
   * Erases the key which the instance holds, or gives it up where it cannot
   * be erased. `decrypt` rejects after this.
   */
  destroy(): void;
}

/**
 * What makes the tokens of the purpose "public" of one version: it signs
 * payloads with the private key which it holds.
 *
 * Use {@link createV5Signer} or {@link createV6Signer} to create instances
 * that implement this interface.
 */
export interface PasetoSigner {
  /** The version of the tokens: e.g. "v5". */
  readonly version: string;
  /** The purpose of the tokens. */
  readonly purpose: "public";
  /**
   * Signs a payload of any octets, and gives the token, which has the
   * payload as it is: it is not encrypted.
   *
   * @throws {PasetoError} if an argument is not valid, or after `destroy()`.
   */
  sign(payload: Uint8Array, opts?: PasetoSignOptions): Promise<string>;
  /**
   * Erases the private key which the instance holds. `sign` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * What reads the tokens of the purpose "public" of one version: it verifies
 * their signatures with the public key which it holds.
 *
 * Use {@link createV5Verifier} or {@link createV6Verifier} to create
 * instances that implement this interface.
 */
export interface PasetoVerifier {
  /** The version of the tokens: e.g. "v5". */
  readonly version: string;
  /** The purpose of the tokens. */
  readonly purpose: "public";
  /**
   * Verifies a token, and gives its payload and its footer.
   *
   * @throws {PasetoError} if an argument is not valid, or if the token is
   *   not one of the version and the purpose, or its signature is not valid.
   */
  verify(
    token: string,
    opts?: PasetoVerifyOptions,
  ): Promise<PasetoVerifyResult>;
}

/**
 * What signs with a private key of ML-DSA: a signer of `@webpqc/mldsa`, for
 * example. `sign` is called with the message alone, so that it signs with
 * the empty context string, as the tokens require.
 */
export interface MlDsaSigner {
  /** The name of the parameter set: e.g. "ML-DSA-87". */
  readonly alg: string;
  /** Signs a message: returns the signature, or a promise of it. */
  sign(msg: Uint8Array): Uint8Array | Promise<Uint8Array>;
  /** Erases the private key which the instance holds, if it can. */
  destroy?(): void;
}

/**
 * What verifies with a public key of ML-DSA: a verifier of `@webpqc/mldsa`,
 * for example. `verify` is called with the signature and the message alone,
 * so that it verifies with the empty context string, as the tokens require.
 */
export interface MlDsaVerifier {
  /** The name of the parameter set: e.g. "ML-DSA-87". */
  readonly alg: string;
  /**
   * Verifies a signature of a message: returns true, or a promise of it, if
   * and only if the signature is valid.
   */
  verify(sig: Uint8Array, msg: Uint8Array): boolean | Promise<boolean>;
}

/**
 * The function of ML-DSA which derives a key pair [publicKey, privateKey]
 * from a seed of 32 octets: `deriveMlDsa87KeyPair` of `@webpqc/mldsa`, for
 * example.
 */
export type DeriveMlDsaKeyPair = (
  seed: Uint8Array,
) => Promise<[Uint8Array, Uint8Array]>;

/**
 * The function of ML-DSA which creates a signer for a private key, which is
 * the seed: `createMlDsa87Signer` of `@webpqc/mldsa`, for example.
 *
 * The seed which it is given is erased once the signer is created: the
 * signer has to hold a copy of it, or what it makes out of it, as the one of
 * `@webpqc/mldsa` does, and not the array itself.
 */
export type CreateMlDsaSigner = (sk: Uint8Array) => Promise<MlDsaSigner>;

/**
 * The function of ML-DSA which creates a verifier for a public key:
 * `createMlDsa87Verifier` of `@webpqc/mldsa`, for example.
 */
export type CreateMlDsaVerifier = (pk: Uint8Array) => Promise<MlDsaVerifier>;
