// XChaCha20 (draft-irtf-cfrg-xchacha), which the Web Cryptography API does
// not have: ChaCha20 with a key which HChaCha20 makes out of the key and the
// first 16 octets of a nonce of 24.
//
// This module has nothing but function declarations, so that a bundler drops
// what an application does not use.

/** Reads a 32-bit word in little endian. */
function wordOf(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8) |
    (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24);
}

/**
 * The quarter round of ChaCha20 (RFC 8439, Section 2.1) on the words `a`,
 * `b`, `c` and `d` of the state. No branch and no index depends on the
 * words, which are secret.
 */
function quarterRound(
  x: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
): void {
  let t: number;
  x[a] += x[b];
  t = x[d] ^ x[a];
  x[d] = (t << 16) | (t >>> 16);
  x[c] += x[d];
  t = x[b] ^ x[c];
  x[b] = (t << 12) | (t >>> 20);
  x[a] += x[b];
  t = x[d] ^ x[a];
  x[d] = (t << 8) | (t >>> 24);
  x[c] += x[d];
  t = x[b] ^ x[c];
  x[b] = (t << 7) | (t >>> 25);
}

/** The twenty rounds of ChaCha20 on a state, which is overwritten. */
function rounds(x: Uint32Array): void {
  for (let i = 0; i < 10; i++) {
    // A column round, and a diagonal round.
    quarterRound(x, 0, 4, 8, 12);
    quarterRound(x, 1, 5, 9, 13);
    quarterRound(x, 2, 6, 10, 14);
    quarterRound(x, 3, 7, 11, 15);
    quarterRound(x, 0, 5, 10, 15);
    quarterRound(x, 1, 6, 11, 12);
    quarterRound(x, 2, 7, 8, 13);
    quarterRound(x, 3, 4, 9, 14);
  }
}

/** Writes the constants of ChaCha20, "expand 32-byte k", to a state. */
function setConstants(x: Uint32Array): void {
  x[0] = 0x61707865;
  x[1] = 0x3320646e;
  x[2] = 0x79622d32;
  x[3] = 0x6b206574;
}

/**
 * Encrypts, or decrypts, with XChaCha20: what
 * `crypto_stream_xchacha20_xor` of libsodium gives. The block counter starts
 * at zero.
 *
 * @param key The key of 32 octets.
 * @param nonce The nonce of 24 octets.
 * @param data The plaintext, or the ciphertext.
 * @returns The ciphertext, or the plaintext, in a new array.
 */
export function xchacha20(
  key: Uint8Array,
  nonce: Uint8Array,
  data: Uint8Array,
): Uint8Array {
  // HChaCha20 (draft-irtf-cfrg-xchacha, Section 2.2): the first and the last
  // rows of the state after the rounds, to which nothing is added.
  const s = new Uint32Array(16);
  setConstants(s);
  for (let i = 0; i < 8; i++) {
    s[4 + i] = wordOf(key, 4 * i);
  }
  for (let i = 0; i < 4; i++) {
    s[12 + i] = wordOf(nonce, 4 * i);
  }
  rounds(s);
  // ChaCha20 with a counter of 64 bits, which is zero, and the rest of the
  // nonce.
  const k = new Uint32Array(16);
  setConstants(k);
  for (let i = 0; i < 4; i++) {
    k[4 + i] = s[i];
    k[8 + i] = s[12 + i];
  }
  k[14] = wordOf(nonce, 16);
  k[15] = wordOf(nonce, 20);
  const x = new Uint32Array(16);
  const out = new Uint8Array(data.length);
  for (let offset = 0; offset < data.length; offset += 64) {
    x.set(k);
    rounds(x);
    const n = Math.min(64, data.length - offset);
    for (let i = 0; i < n; i++) {
      // A word of the key stream is the sum of the words of the two states.
      out[offset + i] = data[offset + i] ^
        ((x[i >> 2] + k[i >> 2]) >>> (8 * (i & 3)));
    }
    // The counter, which is not secret.
    k[12]++;
    if (k[12] === 0) {
      k[13]++;
    }
  }
  // What has the keys in it.
  s.fill(0);
  k.fill(0);
  x.fill(0);
  return out;
}
