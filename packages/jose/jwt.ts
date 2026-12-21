/**
 * JWTs (RFC 7519) which are signed with ML-DSA (RFC 9964) or SLH-DSA: JWSs in
 * the JWS Compact Serialization whose payload is the claims, signed and
 * verified as `@webpqc/jose/jws` does, by a signer and a verifier which have
 * the key and the name of the algorithm.
 *
 * @example
 *
 * ```ts
 * import { signJwt, verifyJwt } from "@webpqc/jose/jwt";
 * import {
 *   createMlDsa65Signer,
 *   createMlDsa65Verifier,
 *   generateMlDsa65KeyPair,
 *   mlDsa65KeyGen,
 *   mlDsa65Sign,
 *   mlDsa65Verify,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });
 * const now = Math.floor(Date.now() / 1000);
 *
 * const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
 * const jwt = await signJwt(signer, { sub: "alice", iat: now, exp: now + 60 });
 * signer.destroy();
 *
 * const verifier = await createMlDsa65Verifier(pk, { fallback: mlDsa65Verify });
 * const { claims } = await verifyJwt(verifier, jwt, {
 *   requiredClaims: ["exp"],
 * });
 * ```
 *
 * @module
 */

export { JoseError } from "./src/errors.ts";
export type {
  JwtClaims,
  JwtSignOptions,
  JwtVerifyOptions,
  JwtVerifyResult,
} from "./src/jwt/types.ts";
export { signJwt } from "./src/jwt/sign.ts";
export { verifyJwt } from "./src/jwt/verify.ts";
