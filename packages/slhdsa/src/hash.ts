/**
 * The hash functions of a parameter set (FIPS 205, Section 11): SHAKE256 for
 * the parameter sets with SHAKE, and SHA-256 and SHA-512 for the ones with
 * SHA2. See `ShakeHash`, `Sha2Hash` and `Sha2Hash512`.
 *
 * A factory function of a parameter set gives the class of its hash
 * functions to what it creates, so that an application bundles only the
 * hash functions of the parameter sets which it uses.
 */
export interface SlhDsaHash {
  /**
   * Sets PK.seed of the key in use, which every hash but H_msg and PRF_msg
   * starts with. It may be kept as it is given, not copied, until zero().
   */
  setKey(pkSeed: Uint8Array): void;

  /**
   * F, H and PRF (FIPS 205, Section 11): the hash value of n octets of an
   * input of n octets (F, PRF) or 2n octets (H) with an address. This is
   * where almost all the time of SLH-DSA goes.
   *
   * `out` may overlap `inp`.
   */
  hash(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
    inOff: number,
    inLen: number,
  ): void;

  /**
   * T_l (FIPS 205, Section 11): the hash value of n octets of an input of
   * any length with an address.
   */
  hashLong(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
  ): void;

  /**
   * H_msg (FIPS 205, Section 11): the message digest, which fills `out`, of
   * a message given as the parts to be hashed one after another.
   */
  hashMessage(
    out: Uint8Array,
    r: Uint8Array,
    pkSeed: Uint8Array,
    pkRoot: Uint8Array,
    msgParts: Uint8Array[],
  ): void;

  /** Wipes what hashing left behind, and forgets the key. */
  zero(): void;
}

/** The hash functions of a parameter set with the one which only signs. */
export interface SlhDsaSignHash extends SlhDsaHash {
  /**
   * PRF_msg (FIPS 205, Section 11): the randomizer R, which fills `out`, of
   * a message given as the parts to be hashed one after another.
   */
  prfMessage(
    out: Uint8Array,
    skPrf: Uint8Array,
    optRand: Uint8Array,
    msgParts: Uint8Array[],
  ): void;
}

/**
 * The class of the hash functions of a parameter set.
 *
 * @param n The security parameter: the size of a hash value in octets.
 */
export type SlhDsaHashClass<H extends SlhDsaHash = SlhDsaHash> = new (
  n: number,
) => H;
