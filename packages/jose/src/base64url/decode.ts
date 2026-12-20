// See the comment at the top of ./encode.ts.

import { ownOf } from "../own.ts";

/**
 * Maps the code of a character in the URL and filename safe alphabet
 * (RFC 4648, Section 5) to its 6-bit value, or to -1 for any other character.
 *
 * As the encoder, it is computed without a table and without a branch.
 */
function valueOf(c: number): number {
  // (lo - c) & (c - hi) is negative if and only if lo < c < hi, and >> 31
  // makes -1 out of it, and 0 out of anything else. c is a UTF-16 code unit,
  // or NaN beyond the end of the string, which the operators take for 0.
  return -1 +
    ((((64 - c) & (c - 91)) >> 31) & (c - 64)) + // "A"-"Z": c - 65
    ((((96 - c) & (c - 123)) >> 31) & (c - 70)) + // "a"-"z": c - 71
    ((((47 - c) & (c - 58)) >> 31) & (c + 5)) + // "0"-"9": c + 4
    ((((44 - c) & (c - 46)) >> 31) & 63) + // "-": 62
    ((((94 - c) & (c - 96)) >> 31) & 64); // "_": 63
}

/**
 * Decodes a base64url string without padding (RFC 7515, Section 2).
 *
 * It accepts nothing but the one encoding which the encoder gives for the
 * octets: no padding, no character out of the alphabet (so no white space),
 * and no bit set in the last character which is not a part of the octets.
 * Two strings therefore never decode to the same octets.
 *
 * @param encoded The string to decode.
 * @returns The octets, or `undefined` if the string is not valid.
 */
export function decodeBase64Url(encoded: string): Uint8Array | undefined {
  const m = encoded.length;
  // 3 octets are 4 characters, 2 are 3, and 1 is 2: nothing is 1 character.
  if (m % 4 === 1) {
    return undefined;
  }
  const out = new Uint8Array(Math.floor(m * 3 / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  let invalid = 0;
  for (let i = 0; i < m; i++) {
    const v = valueOf(encoded.charCodeAt(i));
    // Negative from the first invalid character on.
    invalid |= v;
    acc = (acc << 6) | (v & 63);
    bits += 6;
    // Whether it runs depends on the position alone.
    if (bits >= 8) {
      bits -= 8;
      out[o++] = acc >> bits;
      acc &= (1 << bits) - 1;
    }
  }
  // What is left in acc are the bits of the last character which are not a
  // part of the octets.
  if (invalid < 0 || acc !== 0) {
    out.fill(0);
    return undefined;
  }
  return out;
}

/**
 * Decodes a base64url string without padding, as {@link decodeBase64Url}
 * does, to octets which are not secret: a JWS header, a payload, a signature
 * or a public key.
 *
 * `Uint8Array.fromBase64` of the runtime decodes it, if the runtime has one:
 * several times as fast, which tells for a signature or a public key of a
 * post-quantum algorithm, of thousands of octets. Nothing says that the time
 * which it takes does not depend on the octets, so a private key is decoded
 * by {@link decodeBase64Url}, as everything is in a runtime which has none.
 *
 * It accepts what {@link decodeBase64Url} accepts, and nothing else.
 *
 * @param encoded The string to decode.
 * @returns The octets, or `undefined` if the string is not valid.
 */
export function decodePublicBase64Url(encoded: string): Uint8Array | undefined {
  // Read when it is called: nothing is done when the module is loaded. The
  // one which Uint8Array has itself, and a function: a runtime which has
  // none would otherwise take what something else has put in
  // Object.prototype or Function.prototype for it.
  const fromBase64 = ownOf(Uint8Array, "fromBase64");
  if (typeof fromBase64 !== "function") {
    return decodeBase64Url(encoded);
  }
  const m = encoded.length;
  try {
    // Every option is given, so that none is read from Object.prototype.
    const out: Uint8Array = fromBase64.call(Uint8Array, encoded, {
      alphabet: "base64url",
      lastChunkHandling: "loose",
    });
    // It skips white space and takes padding, and any bits in the last
    // character. A character which is neither is one too many for the
    // octets, which are then fewer than the length is for, but for one after
    // groups of 4, which makes a length that nothing has. What is left to
    // check of the last character are the bits which are not a part of the
    // octets: 4 of them after 2 characters, 2 after 3, and none after 4.
    if (
      m % 4 !== 1 && out.length === Math.floor(m * 3 / 4) &&
      (valueOf(encoded.charCodeAt(m - 1)) & ((1 << (m * 6 % 8)) - 1)) === 0
    ) {
      return out;
    }
  } catch {
    // A character out of the alphabet, or padding which is not valid.
  }
  return undefined;
}
