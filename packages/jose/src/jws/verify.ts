import { checkAlg } from "../alg.ts";
import { decodePublicBase64Url } from "../base64url/decode.ts";
import { JoseError } from "../errors.ts";
import { ownOf } from "../own.ts";
import { checkB64 } from "./b64.ts";
import { checkTyp, typOf } from "./typ.ts";
import {
  DEFAULT_MAX_HEADER_LENGTH,
  DEFAULT_MAX_LENGTH,
  headerOf,
  limitOf,
  partsOf,
} from "./parse.ts";
import type {
  JwsHeader,
  JwsVerifier,
  JwsVerifyOptions,
  JwsVerifyResult,
} from "./types.ts";

/**
 * Verifies a JWS in the JWS Compact Serialization (RFC 7515), and gives its
 * header and its payload.
 *
 * The JWS has to be signed with the algorithm of the verifier: "alg" of the
 * header is checked against the one of the verifier, and never chooses how
 * the JWS is verified. The signature is verified by the verifier, which has
 * the public key and the name of its algorithm, e.g. the one which
 * `createMlDsa65Verifier` of `@webpqc/mldsa` creates.
 *
 * It checks that the JWS has three parts, that the header is the base64url
 * encoding of a JSON object in UTF-8 whose "alg" is the one of the verifier,
 * and that the payload and the signature are in base64url, each with no
 * padding and no other character. A JWS whose header has "crit" is
 * rejected, as the function understands no extension, and so is one whose
 * "b64" is not true (RFC 7797). So is one whose header has, at any depth, a
 * member named "__proto__", which would pollute what the header is copied to
 * with assignment, a lone surrogate, or two members of one name, which
 * another implementation might read otherwise. A parameter of the header is
 * the one which it has itself: nothing of `Object.prototype` is taken for
 * one. A JWS, or a header, which is longer than the limit of the options is
 * rejected before it is decoded. "typ" is checked if the option `typ` is
 * given. The other header parameters, such as "kid", are not checked, and the
 * size of the signature is the verifier's to check.
 *
 * @param verifier What verifies the signature with the public key: see
 *   {@link JwsVerifier}.
 * @param jws The JWS.
 * @param opts Options: see {@link JwsVerifyOptions}.
 * @returns A promise that resolves to the header and the payload of the JWS.
 * @throws {JoseError} if the verifier has no "alg" which is a string other
 *   than "" and "none", if an option is not valid, if the JWS is not one of
 *   the algorithm of the verifier, is longer than a limit or does not have
 *   "typ" of the option, or if its signature is not valid. What the verifier throws is thrown as it is.
 *
 * @example
 *
 * ```ts
 * import { ML_DSA_65, importPublicJwk, verifyJws } from "@webpqc/jose";
 * import {
 *   createMlDsa65Verifier,
 *   mlDsa65Verify,
 * } from "@webpqc/mldsa";
 *
 * async function verify(jwk: unknown, jws: string) {
 *   const verifier = await createMlDsa65Verifier(
 *     importPublicJwk(ML_DSA_65, jwk),
 *     { fallback: mlDsa65Verify },
 *   );
 *   const { header, payload } = await verifyJws(verifier, jws);
 *   return { kid: header.kid, text: new TextDecoder().decode(payload) };
 * }
 * ```
 */
export async function verifyJws(
  verifier: JwsVerifier,
  jws: string,
  opts?: JwsVerifyOptions,
): Promise<JwsVerifyResult> {
  // The verifier is checked as what it may be from a caller without the
  // types, as the signer of signJws is: one which does not tell its
  // algorithm, or which tells "none", which signs nothing, verifies no JWS.
  const alg = verifier?.alg;
  if (typeof alg !== "string" || alg === "" || alg === "none") {
    throw new JoseError(
      '"alg" of verifier must be a string, which is neither empty nor "none"',
    );
  }
  const maxLength = limitOf(opts, "maxLength", DEFAULT_MAX_LENGTH);
  const maxHeaderLength = limitOf(
    opts,
    "maxHeaderLength",
    DEFAULT_MAX_HEADER_LENGTH,
  );
  // An object, if it is given, as limitOf checks.
  const typ = typOf(opts);
  const parts = partsOf(jws, maxLength);
  const header = headerOf(parts[0], maxHeaderLength);
  // The algorithm is the one of the verifier, whatever the JWS says.
  checkAlg(header, alg);
  // The parameters which it lists have to be understood (RFC 7515, Section
  // 4.1.11), and none is.
  if (ownOf(header, "crit") !== undefined) {
    throw new JoseError('"crit" is not supported');
  }
  checkB64(header);
  // The kind of the JWS, if the application tells it, so that one of another
  // kind, which is signed with the same key, is not taken for one of it (RFC
  // 8725, Section 3.11).
  if (typ !== undefined) {
    checkTyp(header, typ);
  }
  const payload = decodePublicBase64Url(parts[1]);
  // Of any size: the verifier knows the one of a signature of its algorithm.
  const sig = decodePublicBase64Url(parts[2]);
  if (payload === undefined || sig === undefined) {
    throw new JoseError("the payload and the signature must be in base64url");
  }
  // The JWS Signing Input (RFC 7515, Section 5.2), which is ASCII by now.
  const input = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  // Nothing but true is a valid signature: not what is only truthy.
  if (await verifier.verify(sig, input) !== true) {
    throw new JoseError("the signature is not valid");
  }
  return { header: header as JwsHeader, payload };
}
