/**
 * This file is based on hpke-js (https://github.com/dajiaji/hpke-js):
 *
 * - packages/common/src/curve/x25519.ts
 * - packages/common/src/curve/montgomery.ts
 * - packages/common/src/curve/modular.ts
 *
 * at eab6d96a54996c10f12b00ba60ff39c5ad6bcc65, which are based on
 * noble-curves (https://github.com/paulmillr/noble-curves): src/ed25519.ts,
 * src/abstract/montgomery.ts and src/abstract/modular.ts at
 * b9d49d2b41d550571a0c5be443ecb62109fa3373, with the timing hardening of
 * c9a8031720412fad1006b4683dbffdf33d2cedf5.
 *
 * hpke-js - MIT License (c) 2022 Ajitomi Daisuke
 * noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com)
 *
 * What differs from them:
 *
 * - Only X25519 is kept, as the one function of RFC 7748: there is no X448,
 *   no key generation and no curve object.
 * - A u-coordinate of low order gives the all-zero output, as RFC 7748
 *   defines it, where they throw. The hybrid KEMs put the output into their
 *   combiner as it is.
 */

// The field prime, 2^255 - 19.
const P = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedn;
// 6 * P, a literal as the other constants are, so that a bundler drops them
// with the function.
const P6 = 0x2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8en;
// (486662 - 2) / 4 (RFC 7748, Section 5)
const A24 = 121665n;

// The u-coordinates whose order divides the cofactor, on the curve and on its
// quadratic twist, other than 0, 1 and P - 1.
const LOW_ORDER_1 =
  325606250916557431795983626356110631294008115727848805560023387167927233504n;
const LOW_ORDER_2 =
  39382357235489614581723060781553021112529911719440698176882885853963445705823n;

function mod(a: bigint): bigint {
  const r = a % P;
  return r >= 0n ? r : P + r;
}

/** x^(2^power) mod P */
function pow2(x: bigint, power: number): bigint {
  while (power-- > 0) {
    x = (x * x) % P;
  }
  return x;
}

/** x^(P - 2) mod P: the inverse of x, and 0 for 0. */
function invert(x: bigint): bigint {
  const x2 = (x * x) % P;
  const b2 = (x2 * x) % P; // x^3, 11
  const b4 = (pow2(b2, 2) * b2) % P; // x^15, 1111
  const b5 = (pow2(b4, 1) * x) % P; // x^31
  const b10 = (pow2(b5, 5) * b5) % P;
  const b20 = (pow2(b10, 10) * b10) % P;
  const b40 = (pow2(b20, 20) * b20) % P;
  const b80 = (pow2(b40, 40) * b40) % P;
  const b160 = (pow2(b80, 80) * b80) % P;
  const b240 = (pow2(b160, 80) * b80) % P;
  const b250 = (pow2(b240, 10) * b10) % P;
  // x^(2^252 - 3)
  const pow_p_5_8 = (pow2(b250, 2) * x) % P;
  // x^(2^255 - 21)
  return (pow2(pow_p_5_8, 3) * b2) % P;
}

// cswap of RFC 7748, adapted to BigInt.
//
// RFC: "dummy = mask(swap) AND (x_2 XOR x_3), where mask(swap) is the all-1
// or all-0 word of the same length as x_2 and x_3". On fixed-width machine
// words both cases cost the same. BigInt has no fixed width, so a {0n, 1n}
// selector does not: V8 short-circuits `0n * v` - and, identically, `0n & v`,
// `v + 0n`, `v - 0n` - to a no-op, while `1n * v` is a real multiply. The
// ladder calls this with swap = k_t XOR k_(t+1), which would make the total
// running time a linear function of how often adjacent bits of the secret
// scalar differ.
//
// So select with a full-width mask instead, and interpolate rather than mask
// off a dummy.

/**
 * The selector for cswap(): `P` to keep, `P + 1` to swap, chosen by the low
 * bit of `swap`. Higher bits are ignored, and `swap` is passed in whole
 * rather than as a {0n, 1n} bit on purpose: `P + (swap & 1n)` would
 * short-circuit the addition whenever the bit is clear. Subtracting `swap`
 * with its low bit cleared keeps every operand full-width instead.
 */
function cmask(swap: bigint): bigint {
  return P + swap - ((swap >> 1n) << 1n);
}

/**
 * Swaps two field elements when `mask` is `P + 1`, and keeps them when it is
 * `P`:
 *
 *   d    = 6P + x_3 - x_2
 *   x_2' = d * mask + x_2   (mod P)      x_3' = (x_2 + x_3) - x_2'
 *
 * The extra `6P * mask` vanishes modulo P. The offset keeps the dividend of
 * the reduction positive and in one word-count band for both masks.
 * JavaScript BigInt has no constant-time contract; this removes the
 * selector-dependent short-circuits, not every value-dependent timing
 * difference.
 *
 * Both elements must already be reduced mod P.
 */
function cswap(mask: bigint, x_2: bigint, x_3: bigint): [bigint, bigint] {
  const a = ((P6 + x_3 - x_2) * mask + x_2) % P;
  return [a, x_2 + x_3 - a];
}

/**
 * The Montgomery ladder of RFC 7748, Section 5: the u-coordinate of the
 * point `u` multiplied by the scalar `k`, which has the bit 254 set and no
 * bit above it.
 */
function ladder(u: bigint, k: bigint): bigint {
  const x_1 = u;
  let x_2 = 1n;
  let z_2 = 0n;
  let x_3 = u;
  let z_3 = 1n;
  // The RFC tracks `swap` across rounds to hold k_t XOR k_(t+1); the low bit
  // of `kx >> t` is the same value, without the carried state. The bit 254
  // of k is set and everything above it is clear, so `kx >> t` is never zero
  // and its width is a function of t alone, never of a secret bit.
  const kx = k ^ (k >> 1n);
  for (let t = 254; t >= 0; t--) {
    const mask = cmask(kx >> BigInt(t));
    // Every state of the ladder below is reduced, as cswap() requires.
    [x_2, x_3] = cswap(mask, x_2, x_3);
    [z_2, z_3] = cswap(mask, z_2, z_3);

    const A = x_2 + z_2;
    const AA = mod(A * A);
    const B = x_2 - z_2;
    const BB = mod(B * B);
    const E = AA - BB;
    const C = x_3 + z_3;
    const D = x_3 - z_3;
    const DA = mod(D * A);
    const CB = mod(C * B);
    const dacb = DA + CB;
    const da_cb = DA - CB;
    x_3 = mod(dacb * dacb);
    z_3 = mod(x_1 * mod(da_cb * da_cb));
    x_2 = mod(AA * BB);
    z_2 = mod(E * (AA + A24 * E));
  }
  // The trailing cswap: the `swap` of the RFC holds k_0 here.
  const mask = cmask(k);
  [x_2, x_3] = cswap(mask, x_2, x_3);
  [z_2, z_3] = cswap(mask, z_2, z_3);
  return mod(x_2 * invert(z_2));
}

function check(value: Uint8Array, name: string): void {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new Error(`${name} must be a Uint8Array of 32 octets`);
  }
}

/**
 * X25519 of [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html), Section
 * 5, in TypeScript: the scalar multiplication on Curve25519.
 *
 * Pass it as the option `x25519` to {@link createX25519Encapsulator},
 * {@link createX25519Decapsulator} and {@link deriveX25519KeyPair} (through
 * the functions of the hybrid KEM) for the runtimes whose Web Cryptography API
 * has no X25519. Only an application which imports it has it in its bundle.
 *
 * It is written with `BigInt`, which gives no guarantee of running in
 * constant time. A u-coordinate of low order gives 32 zero octets: checking
 * that is the caller's, where it matters.
 *
 * @param k A scalar (32 octets), which is clamped as the RFC says.
 * @param u A u-coordinate (32 octets): the public key of the peer, or the
 *   base point 9 for the public key of `k`.
 * @returns The u-coordinate of the product (32 octets).
 *
 * @example
 *
 * ```ts
 * import { x25519 } from "@webpqc/hybridkem";
 *
 * const base = new Uint8Array(32);
 * base[0] = 9;
 * const skA = crypto.getRandomValues(new Uint8Array(32));
 * const skB = crypto.getRandomValues(new Uint8Array(32));
 * // x25519(skA, pkB) and x25519(skB, pkA) contain the same octets
 * const ssA = x25519(skA, x25519(skB, base));
 * const ssB = x25519(skB, x25519(skA, base));
 * ```
 */
export function x25519(k: Uint8Array, u: Uint8Array): Uint8Array {
  check(k, "k");
  check(u, "u");
  // The integers of the octets in little-endian order. The most significant
  // bit of u is masked, and u is reduced modulo P (RFC 7748, Section 5).
  let point = 0n;
  let scalar = 0n;
  for (let i = 31; i >= 0; i--) {
    point = (point << 8n) | BigInt(i === 31 ? u[i] & 0x7f : u[i]);
    // decodeScalar25519: the three least significant bits and the most
    // significant bit are cleared, and the second most significant bit is
    // set.
    scalar = (scalar << 8n) |
      BigInt(i === 31 ? (k[i] & 0x7f) | 0x40 : i === 0 ? k[i] & 0xf8 : k[i]);
  }
  point %= P;
  const out = new Uint8Array(32);
  // The ladder sends every u of low order to zero. It is not run for them:
  // the result is known, and they drive it into a degenerate state whose
  // zero operands amplify what timing differences remain.
  if (
    point !== 0n && point !== 1n && point !== P - 1n &&
    point !== LOW_ORDER_1 && point !== LOW_ORDER_2
  ) {
    let product = ladder(point, scalar);
    for (let i = 0; i < 32; i++) {
      out[i] = Number(product & 0xffn);
      product >>= 8n;
    }
  }
  return out;
}
