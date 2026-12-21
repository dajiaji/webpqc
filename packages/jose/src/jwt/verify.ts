import { JoseError } from "../errors.ts";
import { objectOf } from "../json/parse.ts";
import { verifyJws } from "../jws/verify.ts";
import type { JwsVerifier } from "../jws/types.ts";
import { ownOf } from "../own.ts";
import { stringsOf } from "../strings.ts";
import { audiencesOf, checkClaims, dateOf } from "./claims.ts";
import type { JwtClaims, JwtVerifyOptions, JwtVerifyResult } from "./types.ts";

/**
 * Reads an option of {@link verifyJwt} which is a time or a duration.
 *
 * @throws {JoseError} if it is given and is not a finite number which is not
 *   negative.
 */
function secondsOf(opts: object | undefined, name: string): number | undefined {
  const value = opts === undefined ? undefined : ownOf(opts, name);
  if (
    value !== undefined && !(Number.isFinite(value) && value as number >= 0)
  ) {
    throw new JoseError(`${name} must be a non-negative number of seconds`);
  }
  return value as number | undefined;
}

/**
 * Reads an option of {@link verifyJwt} which is a string.
 *
 * @throws {JoseError} if it is given and is not a string.
 */
function stringOf(opts: object | undefined, name: string): string | undefined {
  const value = opts === undefined ? undefined : ownOf(opts, name);
  if (value !== undefined && typeof value !== "string") {
    throw new JoseError(`${name} must be a string`);
  }
  return value as string | undefined;
}

/**
 * Checks that a claim, if the option for it is given, is the one of the
 * option.
 */
function checkClaim(
  claims: Record<string, unknown>,
  name: string,
  expected: string | undefined,
): void {
  if (expected !== undefined && ownOf(claims, name) !== expected) {
    throw new JoseError(`"${name}" must be "${expected}"`);
  }
}

/**
 * Verifies a JWT (RFC 7519), and gives its header and its claims.
 *
 * It is {@link verifyJws} of the JWT, with the same options for the JWS, of
 * which the payload has to be a JSON object: the claims. It is read as the
 * header is, so one which has, at any depth, a member named "__proto__", a
 * lone surrogate, or two members of one name, is rejected. The claims are
 * looked at only once the signature is verified.
 *
 * The registered claims (RFC 7519, Section 4.1) are checked where the JWT has
 * them, and none is required unless the option `requiredClaims` names it:
 *
 * - each has to be of its type: see {@link JwtClaims};
 * - "exp" has to be after the current time, "nbf" not after it, and "iat"
 *   not after it either: a JWT is not issued in the future. Each is allowed
 *   the option `clockTolerance`;
 * - "iss", "sub" and "aud" have to be the options `issuer`, `subject` and
 *   `audience`, if they are given. A JWT which has "aud" is rejected if
 *   `audience` is not given (RFC 7519, Section 4.1.3).
 *
 * So a JWT which has no "exp" never expires: give `requiredClaims`, e.g.
 * `["exp"]`, or `maxTokenAge`, where it has to.
 *
 * @param verifier What verifies the signature with the public key: see
 *   {@link JwsVerifier}.
 * @param jwt The JWT.
 * @param opts Options: see {@link JwtVerifyOptions}.
 * @returns A promise that resolves to the header and the claims of the JWT.
 * @throws {JoseError} for what {@link verifyJws} throws for, if an option is
 *   not valid, if the payload is not a JSON object, or if a claim is not
 *   valid.
 *
 * @example
 *
 * ```ts
 * import { verifyJwt } from "@webpqc/jose";
 * import {
 *   createMlDsa65Verifier,
 *   mlDsa65Verify,
 * } from "@webpqc/mldsa";
 *
 * async function verify(pk: Uint8Array, jwt: string) {
 *   const verifier = await createMlDsa65Verifier(pk, { fallback: mlDsa65Verify });
 *   const { claims } = await verifyJwt(verifier, jwt, {
 *     typ: "JWT",
 *     issuer: "https://issuer.example",
 *     audience: "https://app.example",
 *     requiredClaims: ["exp"],
 *     clockTolerance: 30,
 *   });
 *   return claims.sub;
 * }
 * ```
 */
export async function verifyJwt(
  verifier: JwsVerifier,
  jwt: string,
  opts?: JwtVerifyOptions,
): Promise<JwtVerifyResult> {
  // The options are checked before the JWT is read, as verifyJws does the
  // ones of the JWS, and read once: they are the own ones alone.
  if (opts !== undefined && (typeof opts !== "object" || opts === null)) {
    throw new JoseError("opts must be an object");
  }
  const tolerance = secondsOf(opts, "clockTolerance") ?? 0;
  const maxTokenAge = secondsOf(opts, "maxTokenAge");
  const issuer = stringOf(opts, "issuer");
  const subject = stringOf(opts, "subject");
  const audience = stringOf(opts, "audience");
  const required = opts === undefined
    ? undefined
    : ownOf(opts, "requiredClaims");
  const names = required === undefined ? [] : stringsOf(required);
  if (names === undefined) {
    throw new JoseError("requiredClaims must be an array of strings");
  }
  // Of the time when the options are given: what the JWT is checked against
  // does not depend on how long the verifier takes.
  const now = secondsOf(opts, "now") ?? Date.now() / 1000;

  const { header, payload } = await verifyJws(verifier, jwt, opts);
  const claims = objectOf(
    payload,
    "claims",
    "the payload must be a JSON object",
  );
  checkClaims(claims);

  for (const name of names) {
    if (ownOf(claims, name) === undefined) {
      throw new JoseError(`"${name}" must be present`);
    }
  }
  const exp = dateOf(claims, "exp");
  // The current time has to be before it (RFC 7519, Section 4.1.4).
  if (exp !== undefined && now - tolerance >= exp) {
    throw new JoseError('the JWT has expired ("exp")');
  }
  const nbf = dateOf(claims, "nbf");
  if (nbf !== undefined && now + tolerance < nbf) {
    throw new JoseError('the JWT is not valid yet ("nbf")');
  }
  const iat = dateOf(claims, "iat");
  if (iat !== undefined && now + tolerance < iat) {
    throw new JoseError('"iat" must not be in the future');
  }
  if (maxTokenAge !== undefined) {
    if (iat === undefined) {
      throw new JoseError('"iat" must be present');
    }
    if (now - tolerance > iat + maxTokenAge) {
      throw new JoseError('the JWT is older than maxTokenAge ("iat")');
    }
  }
  checkClaim(claims, "iss", issuer);
  checkClaim(claims, "sub", subject);
  const audiences = audiencesOf(claims);
  // A JWT for an audience is for no application which does not tell what it
  // is, and one for none is for no application which has to be its audience.
  if (audiences !== undefined || audience !== undefined) {
    if (audience === undefined) {
      throw new JoseError('audience must be given for a JWT which has "aud"');
    }
    if (audiences === undefined || !audiences.includes(audience)) {
      throw new JoseError(`"aud" must have "${audience}"`);
    }
  }
  return { header, claims: claims as JwtClaims };
}
