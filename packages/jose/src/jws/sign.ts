import { encodePublicBase64Url } from "../base64url/encode.ts";
import { sizeOfBytes } from "../bytes.ts";
import { JoseError } from "../errors.ts";
import { stringifyObject } from "../json/stringify.ts";
import { ownOf } from "../own.ts";
import { checkB64 } from "./b64.ts";
import type { JwsSigner, JwsSignOptions } from "./types.ts";

/**
 * Signs a payload, and gives the JWS in the JWS Compact Serialization
 * (RFC 7515).
 *
 * The JWS Protected Header has "alg" of the signer, followed by the header
 * parameters of the option `header`, such as "kid". The signature is made by
 * the signer, which has the private key and the name of its algorithm, e.g.
 * the one which `createMlDsa65Signer` of `@webpqc/mldsa` creates.
 *
 * "alg" is always the one of the signer: one in the option `header` is
 * replaced. The other parameters are not checked, except "b64", which must
 * not tell that the payload is not encoded (RFC 7797), as it always is, and
 * "crit", which must not be present, as {@link verifyJws} understands no
 * extension. Nor may the option have "toJSON", which `JSON.stringify` would
 * call, to write what it gives in place of this header, nor, at any depth, a
 * member named "__proto__" or a lone surrogate, which {@link verifyJws}
 * rejects.
 *
 * @param signer What signs with the private key: see {@link JwsSigner}.
 * @param payload The payload.
 * @param opts Options: see {@link JwsSignOptions}.
 * @returns A promise that resolves to the JWS.
 * @throws {JoseError} if the signer has no "alg" which is a string other
 *   than "" and "none", if the payload is not a Uint8Array, if the header is
 *   not an object which JSON can represent, has "toJSON", "crit",
 *   "__proto__" or a lone surrogate, or if the signer does not give a
 *   Uint8Array. What the
 *   signer throws is thrown as it is.
 *
 * @example
 *
 * ```ts
 * import { ML_DSA_65, importPrivateJwk, signJws } from "@webpqc/jose";
 * import {
 *   createMlDsa65Signer,
 *   mlDsa65Sign,
 * } from "@webpqc/mldsa";
 *
 * async function sign(jwk: unknown, kid: string, payload: Uint8Array) {
 *   const sk = importPrivateJwk(ML_DSA_65, jwk);
 *   const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
 *   sk.fill(0);
 *   const jws = await signJws(signer, payload, { header: { kid } });
 *   signer.destroy();
 *   return jws;
 * }
 * ```
 */
export async function signJws(
  signer: JwsSigner,
  payload: Uint8Array,
  opts?: JwsSignOptions,
): Promise<string> {
  // The signer is checked as what it may be from a caller without the types:
  // the JWS of one which has no name of its algorithm would not tell what it
  // is signed with.
  // Nor does "none" name an algorithm which signs, nor "" any.
  const alg = signer?.alg;
  if (typeof alg !== "string" || alg === "" || alg === "none") {
    throw new JoseError(
      '"alg" of signer must be a string, which is neither empty nor "none"',
    );
  }
  const size = sizeOfBytes(payload);
  if (size < 0) {
    throw new JoseError("payload must be a Uint8Array");
  }
  // So is the option, which is the one which the options have themselves:
  // a `header` which they inherit, e.g. from Object.prototype which something
  // else has polluted, would be signed as the one of the caller.
  const params = opts == null ? undefined : ownOf(opts, "header");
  if (
    params !== undefined &&
    (typeof params !== "object" || params === null || Array.isArray(params))
  ) {
    throw new JoseError("header must be an object");
  }
  // The header has no prototype. What is checked and what is written is so
  // its own parameters alone, which are read once from the option, as they
  // are copied: nothing of Object.prototype is read, where "b64" and "toJSON"
  // might be accessors, which give something else each time and are given
  // the header itself, to write to it.
  //
  // "alg" is the one of the signer whatever the option has for it, and the
  // first parameter, but for the ones whose names are integers, which
  // JSON.stringify writes before the others.
  const header: Record<string, unknown> = {
    __proto__: null,
    alg,
    ...(params as object | undefined),
  };
  header.alg = alg;
  checkB64(header);
  // Nor is a JWS made which verifyJws would reject for "crit", as no
  // extension is understood.
  if (header.crit !== undefined) {
    throw new JoseError('"crit" is not supported');
  }
  // Not a header which has "toJSON", which JSON.stringify would write in
  // place of the header which is checked above, with any "alg" and "b64".
  // What is checked above are the values which the header has itself, which
  // nothing else refers to, and are not objects: they are as it is written.
  const json = stringifyObject(header, "header");
  const utf8 = new TextEncoder().encode(json);
  // The JWS Signing Input (RFC 7515, Section 5.1), which is ASCII. The
  // payload is read here, before anything is awaited.
  const input = `${encodePublicBase64Url(utf8, utf8.length)}.${
    encodePublicBase64Url(payload, size)
  }`;
  // The signer gets the message alone: no context string, for example.
  const sig = await signer.sign(new TextEncoder().encode(input));
  // e.g. not the ArrayBuffer which the Web Cryptography API gives.
  const sigSize = sizeOfBytes(sig);
  if (sigSize < 0) {
    throw new JoseError("the signature must be a Uint8Array");
  }
  return `${input}.${encodePublicBase64Url(sig, sigSize)}`;
}
