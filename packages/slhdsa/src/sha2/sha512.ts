/**
 * SHA-512 (NIST FIPS 180-4), as much of it as SLH-DSA needs: the compression
 * function, which hashes a block of 128 octets into a state of eight 64-bit
 * words. See `Sha2` in `sha2.ts` for the inputs of any length.
 *
 * A 64-bit word is two 32-bit words here, the high one first (a BigInt is
 * too slow in JavaScript): the state is 16 of them, in the order in which
 * the hash value has them.
 */

// deno-fmt-ignore
/** The initial hash value (FIPS 180-4, Section 5.3.5). */
export const SHA512_IV: Int32Array = /* @__PURE__ */ new Int32Array([
  0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b,
  0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
  0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f,
  0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
]);

/** The number of the words which the compression function works on. */
export const SHA512_W_SIZE = 160;

// The round constants (FIPS 180-4, Section 4.2.3).
// deno-fmt-ignore
const K = /* @__PURE__ */ new Int32Array([
  0x428a2f98, 0xd728ae22, 0x71374491, 0x23ef65cd,
  0xb5c0fbcf, 0xec4d3b2f, 0xe9b5dba5, 0x8189dbbc,
  0x3956c25b, 0xf348b538, 0x59f111f1, 0xb605d019,
  0x923f82a4, 0xaf194f9b, 0xab1c5ed5, 0xda6d8118,
  0xd807aa98, 0xa3030242, 0x12835b01, 0x45706fbe,
  0x243185be, 0x4ee4b28c, 0x550c7dc3, 0xd5ffb4e2,
  0x72be5d74, 0xf27b896f, 0x80deb1fe, 0x3b1696b1,
  0x9bdc06a7, 0x25c71235, 0xc19bf174, 0xcf692694,
  0xe49b69c1, 0x9ef14ad2, 0xefbe4786, 0x384f25e3,
  0x0fc19dc6, 0x8b8cd5b5, 0x240ca1cc, 0x77ac9c65,
  0x2de92c6f, 0x592b0275, 0x4a7484aa, 0x6ea6e483,
  0x5cb0a9dc, 0xbd41fbd4, 0x76f988da, 0x831153b5,
  0x983e5152, 0xee66dfab, 0xa831c66d, 0x2db43210,
  0xb00327c8, 0x98fb213f, 0xbf597fc7, 0xbeef0ee4,
  0xc6e00bf3, 0x3da88fc2, 0xd5a79147, 0x930aa725,
  0x06ca6351, 0xe003826f, 0x14292967, 0x0a0e6e70,
  0x27b70a85, 0x46d22ffc, 0x2e1b2138, 0x5c26c926,
  0x4d2c6dfc, 0x5ac42aed, 0x53380d13, 0x9d95b3df,
  0x650a7354, 0x8baf63de, 0x766a0abb, 0x3c77b2a8,
  0x81c2c92e, 0x47edaee6, 0x92722c85, 0x1482353b,
  0xa2bfe8a1, 0x4cf10364, 0xa81a664b, 0xbc423001,
  0xc24b8b70, 0xd0f89791, 0xc76c51a3, 0x0654be30,
  0xd192e819, 0xd6ef5218, 0xd6990624, 0x5565a910,
  0xf40e3585, 0x5771202a, 0x106aa070, 0x32bbd1b8,
  0x19a4c116, 0xb8d2d0c8, 0x1e376c08, 0x5141ab53,
  0x2748774c, 0xdf8eeb99, 0x34b0bcb5, 0xe19b48a8,
  0x391c0cb3, 0xc5c95a63, 0x4ed8aa4a, 0xe3418acb,
  0x5b9cca4f, 0x7763e373, 0x682e6ff3, 0xd6b2b8a3,
  0x748f82ee, 0x5defb2fc, 0x78a5636f, 0x43172f60,
  0x84c87814, 0xa1f0ab72, 0x8cc70208, 0x1a6439ec,
  0x90befffa, 0x23631e28, 0xa4506ceb, 0xde82bde9,
  0xbef9a3f7, 0xb2c67915, 0xc67178f2, 0xe372532b,
  0xca273ece, 0xea26619c, 0xd186b8c7, 0x21c0c207,
  0xeada7dd6, 0xcde0eb1e, 0xf57d4f7f, 0xee6ed178,
  0x06f067aa, 0x72176fba, 0x0a637dc5, 0xa2c898a6,
  0x113f9804, 0xbef90dae, 0x1b710b35, 0x131c471b,
  0x28db77f5, 0x23047d84, 0x32caab7b, 0x40c72493,
  0x3c9ebe0a, 0x15c9bebc, 0x431d67c4, 0x9c100d4c,
  0x4cc5d4be, 0xcb3e42b6, 0x597f299c, 0xfc657e2a,
  0x5fcb6fab, 0x3ad6faec, 0x6c44198c, 0x4a475817,
]);

// 2^32: a sum of the low words is divided by it for the carry.
const B32 = 0x100000000;

/**
 * The compression function of SHA-512 (FIPS 180-4, Section 6.4.2): hashes
 * the 128 octets at `off` of `block` into the state `init`, and writes the
 * next state to `out`, which may be `init`.
 *
 * The low words are added as unsigned numbers, at most five of them, which
 * is exact in a double, and the carry goes to the sum of the high ones.
 * There is no branch and no table lookup which depends on the input.
 *
 * @param w The message schedule, SHA512_W_SIZE words, which is left with
 *   values derived from the block: the caller wipes it.
 */
export function sha512Compress(
  out: Int32Array,
  init: Int32Array,
  w: Int32Array,
  block: Uint8Array,
  off: number,
): void {
  for (let i = 0; i < 32; i++, off += 4) {
    w[i] = (block[off] << 24) | (block[off + 1] << 16) |
      (block[off + 2] << 8) | block[off + 3];
  }
  for (let i = 32; i < 160; i += 2) {
    // sigma0(W[t - 15]): rotr 1, rotr 8, shr 7
    const h15 = w[i - 30];
    const l15 = w[i - 29];
    const s0h = ((h15 >>> 1) | (l15 << 31)) ^ ((h15 >>> 8) | (l15 << 24)) ^
      (h15 >>> 7);
    const s0l = ((l15 >>> 1) | (h15 << 31)) ^ ((l15 >>> 8) | (h15 << 24)) ^
      ((l15 >>> 7) | (h15 << 25));
    // sigma1(W[t - 2]): rotr 19, rotr 61, shr 6
    const h2 = w[i - 4];
    const l2 = w[i - 3];
    const s1h = ((h2 >>> 19) | (l2 << 13)) ^ ((l2 >>> 29) | (h2 << 3)) ^
      (h2 >>> 6);
    const s1l = ((l2 >>> 19) | (h2 << 13)) ^ ((h2 >>> 29) | (l2 << 3)) ^
      ((l2 >>> 6) | (h2 << 26));
    const lo = (s1l >>> 0) + (w[i - 13] >>> 0) + (s0l >>> 0) +
      (w[i - 31] >>> 0);
    w[i + 1] = lo | 0;
    w[i] = (s1h + w[i - 14] + s0h + w[i - 32] + ((lo / B32) | 0)) | 0;
  }
  let ah = init[0], al = init[1];
  let bh = init[2], bl = init[3];
  let ch = init[4], cl = init[5];
  let dh = init[6], dl = init[7];
  let eh = init[8], el = init[9];
  let fh = init[10], fl = init[11];
  let gh = init[12], gl = init[13];
  let hh = init[14], hl = init[15];
  for (let i = 0; i < 160; i += 2) {
    // Sigma1(e): rotr 14, rotr 18, rotr 41
    const s1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^
      ((el >>> 9) | (eh << 23));
    const s1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^
      ((eh >>> 9) | (el << 23));
    // T1 = h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t]
    const t1 = (hl >>> 0) + (s1l >>> 0) + (((el & fl) ^ (~el & gl)) >>> 0) +
      (K[i + 1] >>> 0) + (w[i + 1] >>> 0);
    const t1l = t1 | 0;
    const t1h = (hh + s1h + ((eh & fh) ^ (~eh & gh)) + K[i] + w[i] +
      ((t1 / B32) | 0)) | 0;
    // Sigma0(a): rotr 28, rotr 34, rotr 39
    const s0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^
      ((al >>> 7) | (ah << 25));
    const s0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^
      ((ah >>> 7) | (al << 25));
    // T1 + T2, where T2 = Sigma0(a) + Maj(a, b, c)
    const a = (t1l >>> 0) + (s0l >>> 0) +
      (((al & bl) ^ (al & cl) ^ (bl & cl)) >>> 0);
    const t12h = (t1h + s0h + ((ah & bh) ^ (ah & ch) ^ (bh & ch)) +
      ((a / B32) | 0)) | 0;
    hh = gh;
    hl = gl;
    gh = fh;
    gl = fl;
    fh = eh;
    fl = el;
    // e = d + T1
    const e = (dl >>> 0) + (t1l >>> 0);
    el = e | 0;
    eh = (dh + t1h + ((e / B32) | 0)) | 0;
    dh = ch;
    dl = cl;
    ch = bh;
    cl = bl;
    bh = ah;
    bl = al;
    // a = T1 + T2
    al = a | 0;
    ah = t12h;
  }
  add64(out, init, 0, ah, al);
  add64(out, init, 2, bh, bl);
  add64(out, init, 4, ch, cl);
  add64(out, init, 6, dh, dl);
  add64(out, init, 8, eh, el);
  add64(out, init, 10, fh, fl);
  add64(out, init, 12, gh, gl);
  add64(out, init, 14, hh, hl);
}

// out[i] = init[i] + (h, l), for a 64-bit word at the index i.
function add64(
  out: Int32Array,
  init: Int32Array,
  i: number,
  h: number,
  l: number,
): void {
  const lo = (init[i + 1] >>> 0) + (l >>> 0);
  out[i + 1] = lo | 0;
  out[i] = (init[i] + h + ((lo / B32) | 0)) | 0;
}
