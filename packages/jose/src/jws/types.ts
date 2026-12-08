/**
 * What signs a JWS: the private key, and the algorithm which signs with it.
 *
 * The signers of `@webpqc/mldsa` and `@webpqc/slhdsa`, e.g. the one which
 * `createMlDsa65Signer` creates, are of this type: `alg` is the name of
 * their algorithm, which is the value of "alg" in JOSE. `sign` is called
 * with the message alone, so they sign with the empty context string, as the
 * algorithms for JWS require (RFC 9964, Section 5).
 *
 * Anything else which signs is a plain object, e.g. with a key of the Web
 * Cryptography API:
 *
 * ```ts
 * import { type JwsSigner, signJws } from "@webpqc/jose";
 *
 * async function sign(privateKey: CryptoKey, payload: Uint8Array) {
 *   const signer: JwsSigner = {
 *     alg: "ML-DSA-65",
 *     sign: async (msg) =>
 *       new Uint8Array(
 *         await crypto.subtle.sign(
 *           "ML-DSA-65",
 *           privateKey,
 *           msg as BufferSource,
 *         ),
 *       ),
 *   };
 *   return await signJws(signer, payload);
 * }
 * ```
 */
export interface JwsSigner {
  /**
   * The value of the header parameter "alg": the algorithm which `sign`
   * signs with.
   */
  readonly alg: string;
  /** Signs a message: returns the signature, or a promise of it. */
  sign(msg: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/**
 * What verifies a JWS: the public key, and the algorithm which verifies with
 * it.
 *
 * The verifiers of `@webpqc/mldsa` and `@webpqc/slhdsa`, e.g. the one which
 * `createMlDsa65Verifier` creates, are of this type: `alg` is the name of
 * their algorithm, which is the value of "alg" in JOSE. `verify` is called
 * with the signature and the message alone, so they verify with the empty
 * context string, as the algorithms for JWS require (RFC 9964, Section 5).
 *
 * Anything else which verifies is a plain object, e.g. with a key of the Web
 * Cryptography API:
 *
 * ```ts
 * import { type JwsVerifier, verifyJws } from "@webpqc/jose";
 *
 * async function verify(publicKey: CryptoKey, jws: string) {
 *   const verifier: JwsVerifier = {
 *     alg: "ML-DSA-65",
 *     verify: (sig, msg) =>
 *       crypto.subtle.verify(
 *         "ML-DSA-65",
 *         publicKey,
 *         sig as BufferSource,
 *         msg as BufferSource,
 *       ),
 *   };
 *   return await verifyJws(verifier, jws);
 * }
 * ```
 */
export interface JwsVerifier {
  /**
   * The value of the header parameter "alg" which a JWS has to have: the
   * algorithm which `verify` verifies with.
   */
  readonly alg: string;
  /**
   * Verifies a signature of a message: returns true, or a promise of it, if
   * and only if the signature is valid.
   */
  verify(sig: Uint8Array, msg: Uint8Array): boolean | Promise<boolean>;
}

/**
 * The header parameters which an application gives a JWS, other than "alg".
 * It may have any other parameter as well: the functions of this package
 * neither know nor check them.
 */
export interface JwsHeaderParameters {
  /** The key ID. */
  kid?: string;
  /** The media type of the JWS, e.g. "JWT". */
  typ?: string;
  /** The media type of the payload. */
  cty?: string;
  /** "alg" is the one of the signer, which the function sets. */
  alg?: never;
  /**
   * Not a header parameter: `JSON.stringify` would write what it gives in
   * place of the header, so an object which has it is rejected.
   */
  toJSON?: never;
  /**
   * Not supported: {@link verifyJws} understands no extension, so a header
   * which has it is rejected.
   */
  crit?: never;
  /** Any other header parameter. */
  [name: string]: unknown;
}

/**
 * The JWS Protected Header of a JWS which is verified: "alg" is the one of
 * the verifier. The other parameters are what the JSON of the header has, of
 * whatever type it has them, so check the type of one before using it.
 *
 * It is an object without a prototype, and so is every object in it: it has
 * the parameters of the JWS and nothing else, so `header.kid` is `undefined`
 * for a JWS which has no "kid", whatever `Object.prototype` has. It has no
 * `toString` or `hasOwnProperty` either: use `Object.hasOwn(header, name)`,
 * or `name in header`.
 */
export interface JwsHeader {
  /** The algorithm which the JWS is signed with. */
  alg: string;
  /** Any other header parameter. */
  [name: string]: unknown;
}

/**
 * Options for {@link signJws}.
 */
export interface JwsSignOptions {
  /**
   * The header parameters to protect together with "alg", such as "kid" and
   * "typ".
   */
  header?: JwsHeaderParameters;
}

/**
 * Options for {@link decodeJwsHeader}: the limits of what is read of a JWS,
 * which comes from anywhere.
 *
 * A JWS longer than a limit is rejected before anything is made out of it,
 * so that one which is too large to be any of the application costs it
 * nothing. A limit is a non-negative integer, or `Infinity` for none.
 */
export interface JwsDecodeOptions {
  /**
   * The most characters which the whole JWS may have. Defaults to 1,048,576
   * (1 MiB), which a JWS of any signature of this package's algorithms fits
   * in with a payload of more than 700 KiB.
   */
  maxLength?: number;
  /**
   * The most characters which the header may have, base64url encoded.
   * Defaults to 65,536 (64 KiB).
   */
  maxHeaderLength?: number;
}

/**
 * Options for {@link verifyJws}: the limits of what is read of a JWS, as of
 * {@link JwsDecodeOptions}, and what kind of JWS it has to be. A JWS longer
 * than a limit, or of another kind, is rejected before the verifier is asked.
 */
export interface JwsVerifyOptions extends JwsDecodeOptions {
  /**
   * The media type which "typ" of the header has to be, e.g. "JWT" or
   * "dpop+jwt". It is compared as media types are (RFC 7515, Section
   * 4.1.9): whatever the case of the letters of the type and the subtype,
   * and with or without "application/", so "JWT" is "application/jwt". The
   * parameters after ";", if any, have to be as they are in the option. A
   * JWS which has no "typ" is rejected.
   *
   * Give it where a key signs JWSs of more than one kind, so that one of
   * another kind is not taken for one of this kind (explicit typing, RFC
   * 8725, Section 3.11). By default, "typ" is not checked, as RFC 7515 makes
   * it optional.
   */
  typ?: string;
}

/**
 * What {@link verifyJws} resolves to for a JWS whose signature is valid.
 */
export interface JwsVerifyResult {
  /** The JWS Protected Header. */
  header: JwsHeader;
  /** The payload. */
  payload: Uint8Array;
}
