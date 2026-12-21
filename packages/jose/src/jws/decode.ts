import {
  DEFAULT_MAX_HEADER_LENGTH,
  DEFAULT_MAX_LENGTH,
  headerOf,
  limitOf,
  partsOf,
} from "./parse.ts";
import type { JwsDecodeOptions } from "./types.ts";

/**
 * Decodes the JWS Protected Header of a JWS in the JWS Compact Serialization
 * (RFC 7515), without verifying the signature.
 *
 * It is for what has to be known before the JWS is verified: which key it
 * is signed with ("kid"), and with which algorithm ("alg"). The header is
 * not to be trusted otherwise: it is whatever the one who made the JWS put
 * in it, and {@link verifyJws} gives it again once the signature is
 * verified.
 *
 * It checks only that the JWS and its header are no longer than the limits
 * of the options, that the JWS has three parts, and that the first one is
 * the base64url encoding of a JSON object in UTF-8 which has, at any depth,
 * no member named "__proto__", no lone surrogate and no two members of one
 * name. No parameter is checked, so check the type of one before using it.
 * The header is an object without a prototype, as the one of
 * {@link verifyJws} is: see {@link JwsHeader}.
 *
 * @param jws The JWS.
 * @param opts Options: see {@link JwsDecodeOptions}.
 * @returns The JWS Protected Header.
 * @throws {JoseError} if the JWS has no such header, if it is longer than a
 *   limit, or if a limit is not valid.
 *
 * @example
 *
 * ```ts
 * import { decodeJwsHeader, verifyJws } from "@webpqc/jose";
 * import {
 *   createMlDsa65Verifier,
 *   mlDsa65Verify,
 * } from "@webpqc/mldsa";
 *
 * async function verify(keys: Map<string, Uint8Array>, jws: string) {
 *   const { kid } = decodeJwsHeader(jws);
 *   const pk = typeof kid === "string" ? keys.get(kid) : undefined;
 *   if (pk === undefined) {
 *     throw new Error("unknown key");
 *   }
 *   const verifier = await createMlDsa65Verifier(pk, { fallback: mlDsa65Verify });
 *   return await verifyJws(verifier, jws);
 * }
 * ```
 */
export function decodeJwsHeader(
  jws: string,
  opts?: JwsDecodeOptions,
): Record<string, unknown> {
  const maxLength = limitOf(opts, "maxLength", DEFAULT_MAX_LENGTH);
  const maxHeaderLength = limitOf(
    opts,
    "maxHeaderLength",
    DEFAULT_MAX_HEADER_LENGTH,
  );
  return headerOf(partsOf(jws, maxLength)[0], maxHeaderLength);
}
