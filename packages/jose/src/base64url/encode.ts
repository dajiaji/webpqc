// The encoder and the decoder are separate modules, and have nothing but
// function declarations: an application which only reads JWKs does not bundle
// the encoder, and the one which only writes them the decoder.

import { ownOf } from "../own.ts";
import { encodedLength } from "./length.ts";

/**
 * Maps a 6-bit value to the code of its character in the URL and filename
 * safe alphabet (RFC 4648, Section 5).
 *
 * It is computed without a table and without a branch, so that neither a
 * memory access nor a jump depends on the value, which may be a part of a
 * private key.
 */
function charCodeOf(v: number): number {
  // "A"-"Z" are 65 + v. The others are shifted when v is beyond the range
  // before them: (x - v) >> 8 is -1 if v > x, and 0 otherwise.
  return v + 65 +
    (((25 - v) >> 8) & 6) - // "a"-"z": 71 + v
    (((51 - v) >> 8) & 75) - // "0"-"9": v - 4
    (((61 - v) >> 8) & 13) + // "-":     v - 17
    (((62 - v) >> 8) & 49); // "_":     v + 32
}

/**
 * Encodes the first `n` octets of `bytes` to base64url without padding
 * (RFC 7515, Section 2).
 *
 * @param bytes The octets to encode.
 * @param n The number of the octets, which is the caller's to validate.
 */
export function encodeBase64Url(bytes: Uint8Array, n: number): string {
  const out = new Uint8Array(encodedLength(n));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < n; i++) {
    acc = (acc << 8) | bytes[i];
    bits += 8;
    // Whether it runs once or twice depends on the position alone.
    while (bits >= 6) {
      bits -= 6;
      out[o++] = charCodeOf((acc >> bits) & 63);
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) {
    out[o] = charCodeOf((acc << (6 - bits)) & 63);
  }
  const encoded = new TextDecoder().decode(out);
  // The string cannot be erased, but this copy of it can.
  out.fill(0);
  return encoded;
}

/**
 * Encodes the first `n` octets of `bytes`, which are not secret, to base64url
 * without padding, as {@link encodeBase64Url} does: a JWS header, a payload,
 * a signature, a public key or a hash of it.
 *
 * `toBase64` of the runtime encodes them, if the runtime has one: see
 * `decodePublicBase64Url`. A private key is encoded by
 * {@link encodeBase64Url}.
 *
 * @param bytes The octets to encode.
 * @param n The number of the octets, which is the caller's to validate.
 */
export function encodePublicBase64Url(bytes: Uint8Array, n: number): string {
  // Read when it is called, and the one which Uint8Array.prototype has
  // itself, and a function: not one of the octets, which may have another of
  // their own, nor what something else has put in Object.prototype, which a
  // runtime which has none would otherwise take for it.
  const toBase64 = ownOf(Uint8Array.prototype, "toBase64");
  if (typeof toBase64 === "function") {
    try {
      // Every option is given, so that none is read from Object.prototype.
      const encoded: string = toBase64.call(bytes, {
        alphabet: "base64url",
        omitPadding: true,
      });
      // It encodes all the octets which there are when it reads their
      // number. They are not the first n if the number has changed since the
      // caller read it: of a payload on a buffer which is resized while the
      // header is read, or of octets on a shared buffer which another thread
      // grows at any time, also after a check here. So what it gives is
      // taken only if it is as long as what n octets encode to, which no
      // other number of octets is.
      if (encoded.length === encodedLength(n)) {
        return encoded;
      }
    } catch {
      // It throws for an array whose buffer is detached, which has no
      // octets, and for what is not a Uint8Array.
    }
  }
  // What encodeBase64Url encodes, in every runtime.
  return encodeBase64Url(bytes, n);
}
