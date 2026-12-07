// BLAKE2b (RFC 7693) with a key, which the Web Cryptography API does not
// have. A 64-bit word is two elements of a Uint32Array: its low 32 bits, and
// then its high 32 bits.
//
// This module has nothing but function declarations and literals, so that a
// bundler drops what an application does not use.

/** The initialization vector, which is the one of SHA-512. */
const IV = [
  0xf3bcc908,
  0x6a09e667,
  0x84caa73b,
  0xbb67ae85,
  0xfe94f82b,
  0x3c6ef372,
  0x5f1d36f1,
  0xa54ff53a,
  0xade682d1,
  0x510e527f,
  0x2b3e6c1f,
  0x9b05688c,
  0xfb41bd6b,
  0x1f83d9ab,
  0x137e2179,
  0x5be0cd19,
];

/**
 * The permutations of the words of a block (RFC 7693, Section 2.7): one of
 * the ten for a round, each of sixteen hexadecimal digits.
 */
const SIGMA = "0123456789abcdef" +
  "ea489fd61c02b753" +
  "b8c052fdae367194" +
  "7931dcbe265a40f8" +
  "905724afe1bc683d" +
  "2c6a0b834d75fe19" +
  "c51fed4a0763928b" +
  "db7ec13950f4862a" +
  "6fe9b308c2d714a5" +
  "a2847615fb9e3cd0";

/** The size of a block, in octets. */
const BLOCK_SIZE = 128;

/**
 * The mixing function G (RFC 7693, Section 3.1). `a`, `b`, `c` and `d` are
 * the indices of the low halves of the words of `v`, and `x` and `y` the ones
 * of the words of the block `m`.
 *
 * No branch and no index depends on the words, which are secret where the
 * key or the message is.
 */
function mix(
  v: Uint32Array,
  m: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  x: number,
  y: number,
): void {
  // a = a + b + x: a sum of three halves is less than 2^34, and what is
  // beyond 2^32 of it is the carry.
  let lo = v[a] + v[b] + m[x];
  v[a + 1] = v[a + 1] + v[b + 1] + m[x + 1] + Math.floor(lo / 0x100000000);
  v[a] = lo;
  // d = (d ^ a) >>> 32, which swaps the halves.
  let xl = v[d] ^ v[a];
  let xh = v[d + 1] ^ v[a + 1];
  v[d] = xh;
  v[d + 1] = xl;
  // c = c + d
  lo = v[c] + v[d];
  v[c + 1] = v[c + 1] + v[d + 1] + Math.floor(lo / 0x100000000);
  v[c] = lo;
  // b = (b ^ c) >>> 24
  xl = v[b] ^ v[c];
  xh = v[b + 1] ^ v[c + 1];
  v[b] = (xl >>> 24) | (xh << 8);
  v[b + 1] = (xh >>> 24) | (xl << 8);
  // a = a + b + y
  lo = v[a] + v[b] + m[y];
  v[a + 1] = v[a + 1] + v[b + 1] + m[y + 1] + Math.floor(lo / 0x100000000);
  v[a] = lo;
  // d = (d ^ a) >>> 16
  xl = v[d] ^ v[a];
  xh = v[d + 1] ^ v[a + 1];
  v[d] = (xl >>> 16) | (xh << 16);
  v[d + 1] = (xh >>> 16) | (xl << 16);
  // c = c + d
  lo = v[c] + v[d];
  v[c + 1] = v[c + 1] + v[d + 1] + Math.floor(lo / 0x100000000);
  v[c] = lo;
  // b = (b ^ c) >>> 63
  xl = v[b] ^ v[c];
  xh = v[b + 1] ^ v[c + 1];
  v[b] = (xl << 1) | (xh >>> 31);
  v[b + 1] = (xh << 1) | (xl >>> 31);
}

/**
 * The compression function F (RFC 7693, Section 3.2).
 *
 * @param h The state, which is updated.
 * @param v The working vector: 16 words which are overwritten.
 * @param m The words of the block: 16 words which are overwritten.
 * @param src Where the block is.
 * @param offset Where the block starts in `src`.
 * @param t The number of the octets which are hashed, with this block.
 * @param last Whether the block is the last one.
 */
function compress(
  h: Uint32Array,
  v: Uint32Array,
  m: Uint32Array,
  src: Uint8Array,
  offset: number,
  t: number,
  last: boolean,
): void {
  for (let i = 0; i < 32; i++) {
    const j = offset + 4 * i;
    m[i] = src[j] | (src[j + 1] << 8) | (src[j + 2] << 16) | (src[j + 3] << 24);
  }
  for (let i = 0; i < 16; i++) {
    v[i] = h[i];
    v[16 + i] = IV[i];
  }
  // The counter is less than 2^53: its higher word is zero.
  v[24] ^= t % 0x100000000;
  v[25] ^= Math.floor(t / 0x100000000);
  if (last) {
    v[28] = ~v[28];
    v[29] = ~v[29];
  }
  // Twelve rounds: the last two have the permutations of the first two.
  for (let r = 0; r < 12; r++) {
    const s = 16 * (r % 10);
    // The index of the low half of the word of the block for the place `i`
    // of the round. The permutations are not secret.
    const at = (i: number): number => {
      const c = SIGMA.charCodeAt(s + i);
      return 2 * (c < 58 ? c - 48 : c - 87);
    };
    mix(v, m, 0, 8, 16, 24, at(0), at(1));
    mix(v, m, 2, 10, 18, 26, at(2), at(3));
    mix(v, m, 4, 12, 20, 28, at(4), at(5));
    mix(v, m, 6, 14, 22, 30, at(6), at(7));
    mix(v, m, 0, 10, 20, 30, at(8), at(9));
    mix(v, m, 2, 12, 22, 24, at(10), at(11));
    mix(v, m, 4, 14, 16, 26, at(12), at(13));
    mix(v, m, 6, 8, 18, 28, at(14), at(15));
  }
  for (let i = 0; i < 16; i++) {
    h[i] ^= v[i] ^ v[16 + i];
  }
}

/**
 * BLAKE2b of a message (RFC 7693), with a key if one is given: what
 * `crypto_generichash` of libsodium gives.
 *
 * @param key The key, of at most 64 octets: none if it is empty.
 * @param msg The message.
 * @param size The number of the octets of the hash, from 1 to 64.
 * @returns The hash, which the caller erases if it is secret.
 */
export function blake2b(
  key: Uint8Array,
  msg: Uint8Array,
  size: number,
): Uint8Array {
  const h = Uint32Array.from(IV);
  // The parameter block: the size of the hash, the size of the key, and a
  // fanout and a depth of 1, which are the ones of a sequential hash.
  h[0] ^= 0x01010000 ^ (key.length << 8) ^ size;
  const v = new Uint32Array(32);
  const m = new Uint32Array(32);
  const block = new Uint8Array(BLOCK_SIZE);
  let rest = msg.length;
  let t = 0;
  if (key.length > 0) {
    // The key is the first block, padded with zeros, and the last one if
    // there is no message.
    block.set(key);
    t = BLOCK_SIZE;
    compress(h, v, m, block, 0, t, rest === 0);
    block.fill(0);
  }
  if (rest > 0 || key.length === 0) {
    let offset = 0;
    // The last block is the one which is left, even if it is a whole one.
    while (rest > BLOCK_SIZE) {
      t += BLOCK_SIZE;
      compress(h, v, m, msg, offset, t, false);
      offset += BLOCK_SIZE;
      rest -= BLOCK_SIZE;
    }
    block.set(msg.subarray(offset));
    t += rest;
    compress(h, v, m, block, 0, t, true);
  }
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    out[i] = h[i >> 2] >>> (8 * (i & 3));
  }
  // What has the key or the message in it.
  h.fill(0);
  v.fill(0);
  m.fill(0);
  block.fill(0);
  return out;
}
