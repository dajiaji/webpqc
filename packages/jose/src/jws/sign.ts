import { encodeBase64Url } from "../base64url/encode.ts";
import { sizeOfBytes } from "../bytes.ts";
import { JoseError } from "../errors.ts";
import { checkB64 } from "./b64.ts";
import { rejectProto } from "./proto.ts";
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
 * call, to write what it gives in place of this header, nor a member named
 * "__proto__" at any depth, which {@link verifyJws} rejects.
 *
 * @param signer What signs with the private key: see {@link JwsSigner}.
 * @param payload The payload.
 * @param opts Options: see {@link JwsSignOptions}.
 * @returns A promise that resolves to the JWS.
 * @throws {JoseError} if the signer has no "alg", if the payload is not a
 *   Uint8Array, if the header is not an object which JSON can represent,
 *   has "toJSON", "crit" or "__proto__", or if the signer does not give a
 *   Uint8Array. What the
 *   signer throws is thrown as it is.
 *
 * @example
 *
 * ```ts
 * import { ML_DSA_65, importPrivateJwk, signJws } from "@webpqc/jose";
 * import { createMlDsa65Signer } from "@webpqc/mldsa";
 *
 * async function sign(jwk: unknown, kid: string, payload: Uint8Array) {
 *   const sk = importPrivateJwk(ML_DSA_65, jwk);
 *   const signer = await createMlDsa65Signer(sk);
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
  const alg = signer?.alg;
  if (typeof alg !== "string") {
    throw new JoseError('"alg" of signer must be a string');
  }
  const size = sizeOfBytes(payload);
  if (size < 0) {
    throw new JoseError("payload must be a Uint8Array");
  }
  // So is the option.
  const params = opts?.header;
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
    ...params,
  };
  header.alg = alg;
  checkB64(header);
  // Nor is a JWS made which verifyJws would reject for "crit", as no
  // extension is understood.
  if (header.crit !== undefined) {
    throw new JoseError('"crit" is not supported');
  }
  let json: string | undefined;
  try {
    // Not a header which has "toJSON": JSON.stringify would write what it
    // gives in place of the header which is checked above, with any "alg"
    // and "b64". The replacer throws for "__proto__" at any depth, which
    // verifyJws would reject as well.
    if (header.toJSON === undefined) {
      json = JSON.stringify(header, rejectProto);
    }
  } catch (e) {
    // "__proto__" is thrown for as it is. Otherwise, e.g. a bigint, or an
    // object which refers to itself.
    if (e instanceof JoseError) {
      throw e;
    }
  }
  if (json === undefined) {
    throw new JoseError("header must be what JSON can represent");
  }
  const utf8 = new TextEncoder().encode(json);
  // The JWS Signing Input (RFC 7515, Section 5.1), which is ASCII. The
  // payload is read here, before anything is awaited.
  const input = `${encodeBase64Url(utf8, utf8.length)}.${
    encodeBase64Url(payload, size)
  }`;
  // The signer gets the message alone: no context string, for example.
  const sig = await signer.sign(new TextEncoder().encode(input));
  // e.g. not the ArrayBuffer which the Web Cryptography API gives.
  const sigSize = sizeOfBytes(sig);
  if (sigSize < 0) {
    throw new JoseError("the signature must be a Uint8Array");
  }
  return `${input}.${encodeBase64Url(sig, sigSize)}`;
}
