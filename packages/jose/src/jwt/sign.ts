import { JoseError } from "../errors.ts";
import { parseMembers } from "../json/member.ts";
import { stringifyObject } from "../json/stringify.ts";
import { signJws } from "../jws/sign.ts";
import type { JwsSigner } from "../jws/types.ts";
import { checkClaims } from "./claims.ts";
import type { JwtClaims, JwtSignOptions } from "./types.ts";

/**
 * Signs the claims of a JWT (RFC 7519), and gives the JWT, which is a JWS in
 * the JWS Compact Serialization whose payload is the claims as JSON.
 *
 * It is {@link signJws} of the claims: the header and the signer are as they
 * are there. No claim is added, nor required: give "exp", "iat" and the
 * others which the application needs, as NumericDates where they are times,
 * e.g. `Math.floor(Date.now() / 1000) + 3600` for "exp" an hour from now.
 * The registered claims (RFC 7519, Section 4.1) have to be of their types,
 * which {@link verifyJwt} checks: see {@link JwtClaims}. They are checked as
 * they are written, so that no JWT is made which {@link verifyJwt} rejects for
 * them: a claim which `JSON.stringify` writes as another value, e.g. NaN as
 * null, or which a "toJSON" changes while the claims are written, is checked
 * as it is in the JWT.
 *
 * The claims may not have "toJSON", which `JSON.stringify` would call, to
 * write what it gives in place of them, nor, at any depth, a member named
 * "__proto__" or a lone surrogate, which {@link verifyJwt} rejects. Only the
 * claims which the object has itself are written: nothing of its prototype.
 *
 * @param signer What signs with the private key: see {@link JwsSigner}.
 * @param claims The claims.
 * @param opts Options: see {@link JwtSignOptions}.
 * @returns A promise that resolves to the JWT.
 * @throws {JoseError} if the claims are not an object which JSON can
 *   represent, have a registered claim which is not of its type, or have
 *   "toJSON", "__proto__" or a lone surrogate, or for what {@link signJws}
 *   throws for.
 *
 * @example
 *
 * ```ts
 * import { signJwt } from "@webpqc/jose";
 * import {
 *   createMlDsa65Signer,
 *   generateMlDsa65KeyPair,
 *   mlDsa65KeyGen,
 *   mlDsa65Sign,
 * } from "@webpqc/mldsa";
 *
 * const [, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });
 * const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
 * const now = Math.floor(Date.now() / 1000);
 * const jwt = await signJwt(
 *   signer,
 *   { iss: "https://issuer.example", sub: "alice", iat: now, exp: now + 3600 },
 *   { header: { typ: "JWT", kid: "my-key" } },
 * );
 * signer.destroy();
 * ```
 */
export async function signJwt(
  signer: JwsSigner,
  claims: JwtClaims,
  opts?: JwtSignOptions,
): Promise<string> {
  // The claims are checked as what they may be from a caller without the
  // types.
  if (typeof claims !== "object" || claims === null || Array.isArray(claims)) {
    throw new JoseError("claims must be an object");
  }
  // Without a prototype, as the header of signJws: what is checked and what
  // is written are the own claims alone, which are read once.
  const json = stringifyObject({ __proto__: null, ...claims }, "claims");
  // What is written is checked, as verifyJwt checks it: not the claims before
  // they are written, as "aud" may be an array which a "toJSON" of another
  // claim changes while they are written, and a value such as NaN or a Date
  // is written as another, e.g. null or a string.
  checkClaims(parseMembers(json, "claims") as Record<string, unknown>);
  return await signJws(signer, new TextEncoder().encode(json), opts);
}
