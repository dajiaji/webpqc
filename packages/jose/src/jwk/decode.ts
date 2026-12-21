import { checkAlg } from "../alg.ts";
import { algorithmOf } from "./algorithm.ts";
import { decodeBase64Url, decodePublicBase64Url } from "../base64url/decode.ts";
import { encodedLength } from "../base64url/length.ts";
import { JoseError } from "../errors.ts";
import { ownOf } from "../own.ts";
import type { AkpAlgorithm } from "./types.ts";

/**
 * Checks that a value is a JWK of the key type "AKP" for the algorithm, and
 * returns it as an object whose parameters are still to be checked.
 */
function akpOf(name: string, jwk: unknown): Record<string, unknown> {
  if (typeof jwk !== "object" || jwk === null) {
    throw new JoseError("jwk must be an object");
  }
  const params = jwk as Record<string, unknown>;
  // Every parameter is read with ownOf: one which the JWK inherits, e.g. from
  // a polluted Object.prototype, is not one which it has.
  if (ownOf(params, "kty") !== "AKP") {
    throw new JoseError('"kty" must be "AKP"');
  }
  // "alg" is required for the key type (RFC 9964, Section 3). It tells what
  // "pub" and "priv" are, so a key for another algorithm is not taken for
  // this one.
  checkAlg(params, name);
  return params;
}

/**
 * Decodes a key of `size` octets from the value of a JWK parameter.
 */
function decodeKey(
  value: unknown,
  size: number,
  name: string,
  decode: (encoded: string) => Uint8Array | undefined,
): Uint8Array {
  // The length of the string is checked first, so that one which is too
  // long is rejected without being decoded.
  const key = typeof value === "string" && value.length === encodedLength(size)
    ? decode(value)
    : undefined;
  if (key === undefined) {
    throw new JoseError(`"${name}" must be ${size} octets in base64url`);
  }
  return key;
}

/**
 * Takes the public key out of a JWK of the key type "AKP" (RFC 9964) which
 * is a public key.
 *
 * It checks "kty", "alg", and that "pub" is the base64url encoding, with no
 * padding and no other character, of as many octets as the public key of the
 * algorithm has. A JWK with "priv" is rejected, as it is not a public key:
 * use {@link importPrivateJwk} for it. The other parameters are not checked:
 * check "use" and "key_ops" with {@link checkJwkUsage}. Nor is the public
 * key itself, which is left to the one which uses it, e.g.
 * `createMlDsa65Verifier`.
 *
 * @param alg The algorithm which the key has to be for, such as
 *   {@link ML_DSA_65}.
 * @param jwk The JWK, e.g. the result of `JSON.parse`.
 * @returns The public key.
 * @throws {JoseError} if the JWK is not a public key of the algorithm.
 *
 * @example
 *
 * ```ts
 * import { ML_DSA_65, importPublicJwk } from "@webpqc/jose";
 * import {
 *   createMlDsa65Verifier,
 *   mlDsa65Verify,
 * } from "@webpqc/mldsa";
 *
 * async function verify(jwk: unknown, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createMlDsa65Verifier(
 *     importPublicJwk(ML_DSA_65, jwk),
 *     { fallback: mlDsa65Verify },
 *   );
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function importPublicJwk(
  alg: AkpAlgorithm,
  jwk: unknown,
): Uint8Array {
  const { name, pubSize } = algorithmOf(alg);
  const params = akpOf(name, jwk);
  if (ownOf(params, "priv") !== undefined) {
    throw new JoseError('"priv" must not be present in a public key');
  }
  return decodeKey(ownOf(params, "pub"), pubSize, "pub", decodePublicBase64Url);
}

/**
 * Takes the private key out of a JWK of the key type "AKP" (RFC 9964) which
 * has it.
 *
 * It checks "kty", "alg", and that "pub" and "priv" are the base64url
 * encodings, with no padding and no other character, of as many octets as
 * the keys of the algorithm have. The other parameters are not checked: check
 * "use" and "key_ops" with {@link checkJwkUsage}.
 *
 * "pub" is checked because the key type requires it, but it is not returned:
 * only the algorithm itself can tell that it is the public key of the private
 * key, and a public key which is not would be of no use, or worse (RFC 9964,
 * Section 7.4). The public key of the private key is the one which the
 * algorithm derives from it, e.g. with `deriveMlDsa65KeyPair`: use
 * {@link importKeyPairJwk} to have both, checked to be a key pair.
 *
 * @param alg The algorithm which the key has to be for, such as
 *   {@link ML_DSA_65}.
 * @param jwk The JWK, e.g. the result of `JSON.parse`.
 * @returns The private key.
 * @throws {JoseError} if the JWK is not a private key of the algorithm.
 *
 * @example
 *
 * ```ts
 * import { ML_DSA_65, importPrivateJwk } from "@webpqc/jose";
 * import {
 *   createMlDsa65Signer,
 *   mlDsa65Sign,
 * } from "@webpqc/mldsa";
 *
 * async function sign(jwk: unknown, msg: Uint8Array) {
 *   const sk = importPrivateJwk(ML_DSA_65, jwk);
 *   const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
 *   sk.fill(0);
 *   const sig = await signer.sign(msg);
 *   signer.destroy();
 *   return sig;
 * }
 * ```
 */
export function importPrivateJwk(
  alg: AkpAlgorithm,
  jwk: unknown,
): Uint8Array {
  return decodePrivateJwk(alg, jwk)[1];
}

/**
 * Takes the keys out of a JWK which has the private key, as
 * {@link importPrivateJwk} checks it.
 *
 * @returns The public key and the private key, in this order.
 */
export function decodePrivateJwk(
  alg: AkpAlgorithm,
  jwk: unknown,
): [Uint8Array, Uint8Array] {
  const { name, pubSize, privSize } = algorithmOf(alg);
  const params = akpOf(name, jwk);
  return [
    decodeKey(ownOf(params, "pub"), pubSize, "pub", decodePublicBase64Url),
    decodeKey(ownOf(params, "priv"), privSize, "priv", decodeBase64Url),
  ];
}
