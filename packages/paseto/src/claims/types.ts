import type { PasetoDecryptOptions, PasetoEncryptOptions } from "../types.ts";

/**
 * The claims of a token: the JSON object which is its payload (Payload
 * Processing of the specification).
 *
 * The registered claims are optional, but have to be of their types where
 * they are present: a string for "iss", "sub", "aud" and "jti", and a
 * DateTime for "exp", "nbf" and "iat", which is a string of the Internet
 * Date/Time Format of RFC 3339, Section 5.6, with "T" and "Z" in upper case:
 * e.g. "2039-01-01T00:00:00Z", or "2039-01-01T09:00:00+09:00". Any other
 * claim may be any value which JSON can represent.
 */
export interface PasetoClaims {
  /** The issuer. */
  iss?: string;
  /** The subject. */
  sub?: string;
  /** The audience. */
  aud?: string;
  /** The time after which the token is not accepted, as a DateTime. */
  exp?: string;
  /** The time before which the token is not accepted, as a DateTime. */
  nbf?: string;
  /** The time at which the token was issued, as a DateTime. */
  iat?: string;
  /** The ID of the token. */
  jti?: string;
  /**
   * Not a claim: `JSON.stringify` would write what it gives in place of the
   * claims, so an object which has it is rejected.
   */
  toJSON?: never;
  /** Any other claim. */
  [name: string]: unknown;
}

/**
 * Options for {@link encryptClaims}: the ones of
 * {@link PasetoEncryptOptions} for the token, and when it expires.
 */
export interface PasetoClaimsEncryptOptions extends PasetoEncryptOptions {
  /**
   * How many seconds from now the token expires, if the claims have no
   * "exp": it is given the "exp" of then. A positive number. Defaults to
   * 3,600 (1 hour), which the specification recommends.
   */
  expiresIn?: number;
  /**
   * Whether the token may never expire: no "exp" is given to claims which
   * have none. Not to be given together with `expiresIn`. Defaults to false.
   */
  nonExpiring?: boolean;
  /**
   * The current time as a DateTime, which the default of "exp" is counted
   * from. Defaults to the time of the runtime.
   */
  now?: string;
}

/**
 * Options for {@link signClaims}: the ones of
 * {@link PasetoClaimsEncryptOptions}.
 */
export type PasetoClaimsSignOptions = PasetoClaimsEncryptOptions;

/**
 * Options for {@link decryptClaims}: the ones of
 * {@link PasetoDecryptOptions} for the token, and what its claims have to
 * be.
 */
export interface PasetoClaimsDecryptOptions extends PasetoDecryptOptions {
  /**
   * The current time as a DateTime, to compare "exp", "nbf" and "iat" with.
   * Defaults to the time of the runtime.
   */
  now?: string;
  /**
   * How many seconds the clocks of the issuer and of the application may
   * differ by: "exp", "nbf" and "iat" are each allowed this much. Defaults
   * to 0.
   */
  clockTolerance?: number;
  /**
   * Whether a token which never expires is accepted: one which has no "exp".
   * Defaults to false: a token without "exp" is rejected.
   */
  nonExpiring?: boolean;
  /**
   * The names of the claims which the token has to have, besides "exp":
   * e.g. `["sub", "iat"]`. Only that they are present is checked here.
   * Defaults to none.
   */
  requiredClaims?: string[];
  /**
   * What "iss" has to be. A token which has no "iss" is rejected if it is
   * given. Not checked by default.
   */
  issuer?: string;
  /**
   * What "sub" has to be. A token which has no "sub" is rejected if it is
   * given. Not checked by default.
   */
  subject?: string;
  /**
   * What "aud" has to be. A token which has no "aud" is rejected if it is
   * given. Not checked by default.
   */
  audience?: string;
  /**
   * What "jti" has to be. A token which has no "jti" is rejected if it is
   * given. Not checked by default.
   */
  tokenId?: string;
}

/**
 * Options for {@link verifyClaims}: the ones of
 * {@link PasetoClaimsDecryptOptions}.
 */
export type PasetoClaimsVerifyOptions = PasetoClaimsDecryptOptions;

/**
 * What {@link decryptClaims} resolves to for a token which is authentic and
 * whose claims are valid.
 */
export interface PasetoClaimsDecryptResult {
  /**
   * The claims. The object, and every object in it, has no prototype: it
   * has the claims of the token and nothing which it inherits, so
   * `claims.admin` is `undefined` for a token which has no "admin", whatever
   * `Object.prototype` has. It has no `toString` or `hasOwnProperty` either:
   * use `Object.hasOwn(claims, name)` or `name in claims`.
   */
  claims: PasetoClaims;
  /** The footer of the token, which is empty if it has none. */
  footer: Uint8Array;
}

/**
 * What {@link verifyClaims} resolves to for a token whose signature and
 * claims are valid.
 */
export type PasetoClaimsVerifyResult = PasetoClaimsDecryptResult;
