import type {
  JwsHeader,
  JwsSignOptions,
  JwsVerifyOptions,
} from "../jws/types.ts";

/**
 * The claims of a JWT: the JWT Claims Set (RFC 7519, Section 4).
 *
 * The registered claims are optional, as RFC 7519 makes them, but have to be
 * of their types where they are present: a NumericDate, which is a number of
 * seconds since 1970-01-01T00:00:00Z UTC, for "exp", "nbf" and "iat", a
 * string for "iss", "sub" and "jti", and a string or an array of strings for
 * "aud". Any other claim may be any value which JSON can represent.
 */
export interface JwtClaims {
  /** The issuer. */
  iss?: string;
  /** The subject. */
  sub?: string;
  /** The audience: one, or an array of them. */
  aud?: string | string[];
  /** The time on and after which the JWT is not accepted, as a NumericDate. */
  exp?: number;
  /** The time before which the JWT is not accepted, as a NumericDate. */
  nbf?: number;
  /** The time at which the JWT was issued, as a NumericDate. */
  iat?: number;
  /** The JWT ID. */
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
 * Options for {@link signJwt}: the header parameters, as of
 * {@link JwsSignOptions}.
 */
export type JwtSignOptions = JwsSignOptions;

/**
 * Options for {@link verifyJwt}: the ones of {@link JwsVerifyOptions} for the
 * JWS, and what its claims have to be.
 *
 * The times are NumericDates and the durations are numbers of seconds, as
 * the claims have them: not the milliseconds of `Date.now()`.
 */
export interface JwtVerifyOptions extends JwsVerifyOptions {
  /**
   * The current time as a NumericDate, to compare "exp", "nbf" and "iat"
   * with. Defaults to `Date.now() / 1000`.
   */
  now?: number;
  /**
   * How many seconds the clocks of the issuer and of the application may
   * differ by: "exp", "nbf", "iat" and the option `maxTokenAge` are each
   * allowed this much. Defaults to 0.
   */
  clockTolerance?: number;
  /**
   * How many seconds after "iat" the JWT is accepted. A JWT which has no
   * "iat" is rejected if it is given. Not checked by default.
   */
  maxTokenAge?: number;
  /**
   * The names of the claims which the JWT has to have: the ones which its
   * profile requires, e.g. `["iss", "sub", "aud", "exp", "iat"]` for an ID
   * Token of OpenID Connect, or `["jti", "htm", "htu", "iat"]` for a DPoP
   * proof (RFC 9449). Only that they are present is checked here, and only
   * the registered claims of RFC 7519 are checked otherwise: the rest of what
   * the profile requires is the application's to check, e.g. "nonce" of an
   * ID Token, or "htm", "htu" and "jwk" of a DPoP proof.
   *
   * By default, no claim is required, as RFC 7519 makes them all optional: a
   * JWT which has no "exp" never expires.
   */
  requiredClaims?: string[];
  /**
   * What "iss" has to be. A JWT which has no "iss" is rejected if it is
   * given. Not checked by default.
   */
  issuer?: string;
  /**
   * What "sub" has to be. A JWT which has no "sub" is rejected if it is
   * given. Not checked by default.
   */
  subject?: string;
  /**
   * The audience which the application is: "aud" has to be it, or an array
   * which has it. A JWT which has no "aud" is rejected if it is given, and
   * one which has "aud" is rejected if it is not given (RFC 7519, Section
   * 4.1.3): it is for an audience, which the application does not tell that
   * it is.
   */
  audience?: string;
}

/**
 * What {@link verifyJwt} resolves to for a JWT whose signature and claims
 * are valid.
 */
export interface JwtVerifyResult {
  /** The JWS Protected Header. */
  header: JwsHeader;
  /**
   * The claims. They are an object without a prototype, and so is every
   * object in them, as the header is: `claims.admin` is `undefined` for a
   * JWT which has no "admin", whatever `Object.prototype` has. They have no
   * `toString` or `hasOwnProperty` either: use
   * `Object.hasOwn(claims, name)`, or `name in claims`.
   */
  claims: JwtClaims;
}
