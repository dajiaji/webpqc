import { encodePublicBase64Url } from "../base64url/encode.ts";
import { JoseError } from "../errors.ts";
import { ownOf } from "../own.ts";
import { algorithmOf } from "./algorithm.ts";
import { encodeKey } from "./key.ts";
import type { AkpAlgorithm } from "./types.ts";

/**
 * Options for {@link calculateJwkThumbprint}.
 */
export interface JwkThumbprintOptions {
  /**
   * The hash function, by its name in the Web Cryptography API. Defaults to
   * "SHA-256". No other hash function than these is accepted.
   */
  hash?: "SHA-256" | "SHA-384" | "SHA-512";
}

/**
 * Computes the JWK Thumbprint (RFC 7638) of a public key, as the JWK of the
 * key type "AKP" which {@link exportPublicJwk} gives for it.
 *
 * The hash is taken over the parameters "alg", "kty" and "pub" (RFC 9964,
 * Section 6), with the Web Cryptography API, so a key pair has the
 * thumbprint of its public key. It is commonly used as "kid".
 *
 * @param alg The algorithm of the key, such as {@link ML_DSA_65}.
 * @param publicKey The public key.
 * @param opts Options: see {@link JwkThumbprintOptions}.
 * @returns A promise that resolves to the thumbprint, base64url encoded.
 * @throws {JoseError} if the algorithm is not valid, if the public key is not
 *   a Uint8Array of the size which the algorithm gives it, if the hash function is not one of
 *   {@link JwkThumbprintOptions}, or if "alg" has a character which JSON
 *   escapes, for which the thumbprint is not defined.
 *
 * @example
 *
 * ```ts
 * import { calculateJwkThumbprint, ML_DSA_65, exportPublicJwk } from "@webpqc/jose";
 * import {
 *   generateMlDsa65KeyPair,
 *   mlDsa65KeyGen,
 * } from "@webpqc/mldsa";
 *
 * const [pk, _sk] = await generateMlDsa65KeyPair({ fallback: mlDsa65KeyGen });
 * const jwk = {
 *   ...exportPublicJwk(ML_DSA_65, pk),
 *   kid: await calculateJwkThumbprint(ML_DSA_65, pk),
 * };
 * ```
 */
export async function calculateJwkThumbprint(
  alg: AkpAlgorithm,
  publicKey: Uint8Array,
  opts?: JwkThumbprintOptions,
): Promise<string> {
  // The Web Cryptography API has other hash functions, such as SHA-1, and
  // takes their names in any case. The option is the one which the options
  // have themselves, and not one which they inherit.
  const hash = (opts == null ? undefined : ownOf(opts, "hash")) ?? "SHA-256";
  if (hash !== "SHA-256" && hash !== "SHA-384" && hash !== "SHA-512") {
    throw new JoseError('hash must be "SHA-256", "SHA-384" or "SHA-512"');
  }
  // The values are hashed as they are, without being escaped, so there is no
  // thumbprint for a value which cannot be in JSON without it: one with a
  // quotation mark, a backslash or a control character (RFC 7638, Section
  // 3.3), or with a surrogate which is not one of a pair. algorithmOf has
  // checked that it is a string: a String object would pass the comparison,
  // and a symbol or a bigint would throw another error in it.
  const { name, pubSize } = algorithmOf(alg);
  if (JSON.stringify(name) !== `"${name}"`) {
    throw new JoseError('"alg" must be a string which JSON does not escape');
  }
  // The required parameters in the lexicographic order of their names, with
  // no white space (RFC 7638, Section 3.3).
  const json = `{"alg":"${name}","kty":"AKP","pub":"${
    encodeKey(publicKey, pubSize, "publicKey", encodePublicBase64Url)
  }"}`;
  const digest = new Uint8Array(
    await crypto.subtle.digest(hash, new TextEncoder().encode(json)),
  );
  return encodePublicBase64Url(digest, digest.length);
}
