// The parameter sets are plain literals, with no expression to evaluate, so
// that a bundler drops the ones which an application does not use.

/**
 * A parameter set of SLH-DSA (FIPS 205, Table 2). lg_w is 4 for all of them.
 *
 * The ones with SHAKE and with SHA2 have the same values, and differ in the
 * hash functions: see `SlhDsaHash`.
 */
export interface SlhDsaParams {
  /** The name of the parameter set, as in the Web Cryptography API. */
  readonly name: string;
  /** The security parameter: the size of a hash value in octets. */
  readonly n: number;
  /** The height of the hypertree. */
  readonly h: number;
  /** The number of layers of the hypertree. */
  readonly d: number;
  /** The height of an XMSS tree (h / d). */
  readonly hPrime: number;
  /** The height of a FORS tree. */
  readonly a: number;
  /** The number of FORS trees. */
  readonly k: number;
  /** The size of the message digest in octets. */
  readonly m: number;
}

/** SLH-DSA-SHAKE-128s (NIST security category 1, small signatures). */
export const SLH_DSA_SHAKE_128S: SlhDsaParams = {
  name: "SLH-DSA-SHAKE-128s",
  n: 16,
  h: 63,
  d: 7,
  hPrime: 9,
  a: 12,
  k: 14,
  m: 30,
};

/** SLH-DSA-SHAKE-128f (NIST security category 1, fast signing). */
export const SLH_DSA_SHAKE_128F: SlhDsaParams = {
  name: "SLH-DSA-SHAKE-128f",
  n: 16,
  h: 66,
  d: 22,
  hPrime: 3,
  a: 6,
  k: 33,
  m: 34,
};

/** SLH-DSA-SHAKE-192s (NIST security category 3, small signatures). */
export const SLH_DSA_SHAKE_192S: SlhDsaParams = {
  name: "SLH-DSA-SHAKE-192s",
  n: 24,
  h: 63,
  d: 7,
  hPrime: 9,
  a: 14,
  k: 17,
  m: 39,
};

/** SLH-DSA-SHAKE-192f (NIST security category 3, fast signing). */
export const SLH_DSA_SHAKE_192F: SlhDsaParams = {
  name: "SLH-DSA-SHAKE-192f",
  n: 24,
  h: 66,
  d: 22,
  hPrime: 3,
  a: 8,
  k: 33,
  m: 42,
};

/** SLH-DSA-SHAKE-256s (NIST security category 5, small signatures). */
export const SLH_DSA_SHAKE_256S: SlhDsaParams = {
  name: "SLH-DSA-SHAKE-256s",
  n: 32,
  h: 64,
  d: 8,
  hPrime: 8,
  a: 14,
  k: 22,
  m: 47,
};

/** SLH-DSA-SHAKE-256f (NIST security category 5, fast signing). */
export const SLH_DSA_SHAKE_256F: SlhDsaParams = {
  name: "SLH-DSA-SHAKE-256f",
  n: 32,
  h: 68,
  d: 17,
  hPrime: 4,
  a: 9,
  k: 35,
  m: 49,
};

/** SLH-DSA-SHA2-128s (NIST security category 1, small signatures). */
export const SLH_DSA_SHA2_128S: SlhDsaParams = {
  name: "SLH-DSA-SHA2-128s",
  n: 16,
  h: 63,
  d: 7,
  hPrime: 9,
  a: 12,
  k: 14,
  m: 30,
};

/** SLH-DSA-SHA2-128f (NIST security category 1, fast signing). */
export const SLH_DSA_SHA2_128F: SlhDsaParams = {
  name: "SLH-DSA-SHA2-128f",
  n: 16,
  h: 66,
  d: 22,
  hPrime: 3,
  a: 6,
  k: 33,
  m: 34,
};

/** SLH-DSA-SHA2-192s (NIST security category 3, small signatures). */
export const SLH_DSA_SHA2_192S: SlhDsaParams = {
  name: "SLH-DSA-SHA2-192s",
  n: 24,
  h: 63,
  d: 7,
  hPrime: 9,
  a: 14,
  k: 17,
  m: 39,
};

/** SLH-DSA-SHA2-192f (NIST security category 3, fast signing). */
export const SLH_DSA_SHA2_192F: SlhDsaParams = {
  name: "SLH-DSA-SHA2-192f",
  n: 24,
  h: 66,
  d: 22,
  hPrime: 3,
  a: 8,
  k: 33,
  m: 42,
};

/** SLH-DSA-SHA2-256s (NIST security category 5, small signatures). */
export const SLH_DSA_SHA2_256S: SlhDsaParams = {
  name: "SLH-DSA-SHA2-256s",
  n: 32,
  h: 64,
  d: 8,
  hPrime: 8,
  a: 14,
  k: 22,
  m: 47,
};

/** SLH-DSA-SHA2-256f (NIST security category 5, fast signing). */
export const SLH_DSA_SHA2_256F: SlhDsaParams = {
  name: "SLH-DSA-SHA2-256f",
  n: 32,
  h: 68,
  d: 17,
  hPrime: 4,
  a: 9,
  k: 35,
  m: 49,
};

/** len_2 (FIPS 205, Equation 5.3), which is 3 for all the parameter sets. */
export const WOTS_LEN2 = 3;

export function pkSize(p: SlhDsaParams): number {
  return 2 * p.n;
}

export function skSize(p: SlhDsaParams): number {
  return 4 * p.n;
}

export function sigSize(p: SlhDsaParams): number {
  const fors = p.k * (1 + p.a);
  const xmss = 2 * p.n + WOTS_LEN2 + p.hPrime;
  return p.n * (1 + fors + p.d * xmss);
}
