import { HybridKemError } from "./errors.ts";
import type {
  CreateTraditionalDecapsulator,
  CreateTraditionalEncapsulator,
  DeriveTraditionalKeyPair,
  KemEncapOptions,
  KemEncapsulator,
  TraditionalDecapsulator,
} from "./interfaces.ts";
import { MLKEM768_X25519 } from "./params.ts";
import { copyOf, ownOption, randomBytes, webCrypto } from "./utils.ts";

/**
 * X25519 of RFC 7748: the u-coordinate (32 octets) of the point `u`
 * multiplied by the scalar `k` (32 octets). {@link x25519} is one.
 */
export type X25519Function = (k: Uint8Array, u: Uint8Array) => Uint8Array;

/**
 * Options for {@link createX25519Encapsulator},
 * {@link createX25519Decapsulator} and {@link deriveX25519KeyPair}:
 * {@link hybridKemEncap}, {@link hybridKemDecap} and {@link hybridKemKeyGen}
 * give them as the options `t`.
 */
export interface X25519Options {
  /**
   * X25519 in TypeScript, which is {@link x25519} of this package: used where
   * the Web Cryptography API of the runtime has no X25519, and for whatever
   * the one which it has fails to do. A decapsulator keeps the scalar for it
   * until `destroy()`. Without it, X25519 is the one of the Web Cryptography
   * API only, where the scalar then stays, and the functions reject where
   * that is not there to use.
   */
  fallback?: X25519Function;
  /**
   * If true, the `fallback` is used always, and X25519 of the Web
   * Cryptography API never. It needs the `fallback`. Defaults to false.
   */
  forceFallback?: boolean;
}

const SIZE = 32;
const NAME = "X25519";
// PrivateKeyInfo of an X25519 private key (RFC 8410), up to the key.
const PKCS8_PREFIX = "302e020100300506032b656e04220420";
// The u-coordinates of the two points of order 8, in little-endian order.
const LOW_ORDER_1 =
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";
const LOW_ORDER_2 =
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157";

/** The base point: the u-coordinate 9. */
function base(): Uint8Array {
  const u = new Uint8Array(SIZE);
  u[0] = 9;
  return u;
}

/**
 * Whether X25519 gives 32 zero octets for the u-coordinate, whatever the
 * scalar is: the order of the point is low. The u-coordinate is public.
 *
 * The hybrid KEM defines a shared secret also for such a public key or
 * ciphertext, as X25519 of RFC 7748 does, and the Web Cryptography API
 * rejects it, so it is not asked.
 */
function isLowOrder(u: Uint8Array): boolean {
  let hex = "";
  for (let i = 0; i < SIZE; i++) {
    // The most significant bit is not of the u-coordinate.
    hex += (256 | (i === SIZE - 1 ? u[i] & 0x7f : u[i])).toString(16).slice(1);
  }
  // 0 and 1, and p - 1, p and p + 1 for the prime p = 2^255 - 19: the
  // u-coordinate is taken modulo p.
  return /^(0[01]0{62}|e[cde]f{60}7f)$/.test(hex) || hex === LOW_ORDER_1 ||
    hex === LOW_ORDER_2;
}

/** A scalar, which multiplies u-coordinates. */
interface Scalar {
  /**
   * X25519 of the scalar and `u`. `key` is `u` in the Web Cryptography API,
   * if it is already there.
   */
  mul(u: Uint8Array, key?: CryptoKey): Promise<Uint8Array>;
  /** Erases the scalar. */
  destroy(): void;
}

/** `u` in the Web Cryptography API. */
function importPoint(subtle: SubtleCrypto, u: Uint8Array): Promise<CryptoKey> {
  return subtle.importKey(
    "raw",
    u as Uint8Array<ArrayBuffer>,
    { name: NAME },
    false,
    [],
  );
}

/** X25519 of the private key and the public key in the Web Cryptography API. */
async function deriveBits(
  subtle: SubtleCrypto,
  privateKey: CryptoKey,
  publicKey: CryptoKey,
): Promise<Uint8Array> {
  return new Uint8Array(
    await subtle.deriveBits(
      { name: NAME, public: publicKey },
      privateKey,
      SIZE * 8,
    ),
  );
}

/** Where X25519 runs. */
interface Route {
  /** The Web Cryptography API, unless it is not to be used. */
  readonly subtle: SubtleCrypto | undefined;
  /** The option `fallback`. */
  readonly fallback: X25519Function | undefined;
}

/** Reads the options, each once. */
function routeOf(opts: X25519Options | undefined): Route {
  if (opts != null && Object.getOwnPropertyDescriptor(opts, "useWebCrypto")) {
    throw new Error(
      "useWebCrypto was removed: use fallback and forceFallback instead",
    );
  }
  const fallback = ownOption(opts, "fallback");
  if (fallback !== undefined && typeof fallback !== "function") {
    throw new Error("fallback must be X25519 in TypeScript: a function");
  }
  const force = ownOption(opts, "forceFallback");
  if (force !== undefined && typeof force !== "boolean") {
    throw new Error("forceFallback must be a boolean");
  }
  if (force === true && fallback === undefined) {
    throw new Error("forceFallback needs the option fallback");
  }
  return { subtle: force === true ? undefined : webCrypto(), fallback };
}

/** X25519 in TypeScript, which there is no doing without. */
function fallbackOf(route: Route): X25519Function {
  if (route.fallback === undefined) {
    throw new Error(
      "X25519 of the Web Cryptography API is not available: pass the option fallback",
    );
  }
  return route.fallback;
}

/** The Web Cryptography API is not to be used: the fallback only. */
function withoutSubtle(route: Route): Route {
  return { subtle: undefined, fallback: route.fallback };
}

/**
 * The scalar `k` (32 octets), which the caller erases: in the Web
 * Cryptography API if it has X25519, and for the fallback.
 *
 * With a fallback, whatever the Web Cryptography API fails to do is done by
 * it: for a runtime which has a part of X25519 only, and for a u-coordinate
 * which the runtime does not take. The scalar is kept for that until
 * `destroy()`. Without one, it is in the Web Cryptography API only.
 */
async function scalarOf(k: Uint8Array, route: Route): Promise<Scalar> {
  const subtle = route.subtle;
  let key: CryptoKey | undefined;
  if (subtle !== undefined) {
    const pkcs8 = new Uint8Array(16 + SIZE);
    for (let i = 0; i < 16; i++) {
      pkcs8[i] = parseInt(PKCS8_PREFIX.slice(2 * i, 2 * i + 2), 16);
    }
    pkcs8.set(k, 16);
    try {
      key = await subtle.importKey("pkcs8", pkcs8, { name: NAME }, false, [
        "deriveBits",
      ]);
    } catch {
      // No X25519 there: falls back.
    } finally {
      pkcs8.fill(0);
    }
  }
  // It is told here if there is neither.
  const x25519 = key === undefined ? fallbackOf(route) : route.fallback;
  const scalar = x25519 === undefined ? undefined : k.slice();
  let destroyed = false;
  return {
    mul: async (u, imported) => {
      if (isLowOrder(u)) return new Uint8Array(SIZE);
      if (subtle !== undefined && key !== undefined) {
        try {
          return await deriveBits(
            subtle,
            key,
            imported ?? await importPoint(subtle, u),
          );
        } catch (e: unknown) {
          if (x25519 === undefined) throw e;
          // falls back, for this u-coordinate
        }
      }
      if (destroyed || x25519 === undefined || scalar === undefined) {
        // Nothing is made of what replaces the scalar. A decapsulator says
        // it in its own words.
        throw new Error("the scalar has been erased");
      }
      return copyOf(x25519(scalar, u), SIZE, "the output of x25519");
    },
    destroy: () => {
      destroyed = true;
      key = undefined;
      scalar?.fill(0);
    },
  };
}

/**
 * Derives a key pair of X25519 as the traditional component of
 * MLKEM768-X25519: pass it to {@link hybridKemKeyGen}, with
 * `deriveMlKem768KeyPair` of `@webpqc/mlkem`.
 *
 * It uses X25519 of the Web Cryptography API, and the option `fallback`
 * where that is not there to use: see {@link X25519Options}.
 *
 * It is a component of the hybrid KEM, and not a KEM to use by itself: what
 * it encapsulates is the output of X25519 as it is.
 *
 * @param seed A 32-octet seed, which is the scalar.
 * @param opts Options: see {@link X25519Options}.
 * @returns A promise that resolves to a key pair [publicKey, privateKey],
 *   each 32 octets in length. The private key is a copy of the seed.
 * @throws {HybridKemError} If the seed or the options are not valid, or
 *   X25519 is not available.
 */
export const deriveX25519KeyPair: DeriveTraditionalKeyPair<
  X25519Options
> = /* @__PURE__ */ Object.assign(
  async (
    seed: Uint8Array,
    opts?: X25519Options,
  ): Promise<[Uint8Array, Uint8Array]> => {
    let sk: Uint8Array | undefined;
    try {
      const route = routeOf(opts);
      sk = copyOf(seed, SIZE, "seed");
      const scalar = await scalarOf(sk, route);
      try {
        return [await scalar.mul(base()), sk];
      } finally {
        scalar.destroy();
      }
    } catch (e: unknown) {
      sk?.fill(0);
      throw new HybridKemError(e);
    }
  },
  { hybrid: MLKEM768_X25519 },
);

/**
 * Creates an encapsulator of X25519 as the traditional component of
 * MLKEM768-X25519: pass it to {@link hybridKemEncap}, with
 * `createMlKem768Encapsulator` of `@webpqc/mlkem`.
 *
 * It uses X25519 of the Web Cryptography API, and the option `fallback`
 * where that is not there to use: see {@link X25519Options}.
 *
 * It is a component of the hybrid KEM, and not a KEM to use by itself: what
 * it encapsulates is the output of X25519 as it is.
 *
 * @param pk A public key (32 octets).
 * @param opts Options: see {@link X25519Options}.
 * @returns A promise that resolves to an encapsulator, whose ciphertext and
 *   shared secret are 32 octets in length each.
 * @throws {HybridKemError} If the public key or the options are not valid,
 *   or X25519 is not available.
 */
export const createX25519Encapsulator: CreateTraditionalEncapsulator<
  X25519Options
> = /* @__PURE__ */ Object.assign(
  async (
    pk: Uint8Array,
    opts?: X25519Options,
  ): Promise<KemEncapsulator> => {
    try {
      // The options are read only once, here, and so is the key.
      const route = routeOf(opts);
      const subtle = route.subtle;
      const u = copyOf(pk, SIZE, "pk");
      const lowOrder = isLowOrder(u);
      let key: CryptoKey | undefined;
      if (subtle !== undefined) {
        try {
          // A point of low order is not asked for, which Firefox rejects
          // here: the base point tells whether X25519 is there.
          key = await importPoint(subtle, lowOrder ? base() : u);
        } catch {
          // No X25519 there: falls back.
        }
      }
      if (key === undefined) {
        // It is told here, not on the first encapsulation.
        fallbackOf(route);
      }
      const publicKey = key;
      return {
        encap: async (
          o?: KemEncapOptions,
        ): Promise<[Uint8Array, Uint8Array]> => {
          let k: Uint8Array | undefined;
          try {
            const seed = ownOption(o, "seed");
            if (seed === undefined && subtle !== undefined && publicKey) {
              try {
                // The private key never leaves the Web Cryptography API.
                const pair = await subtle.generateKey({ name: NAME }, false, [
                  "deriveBits",
                ]) as CryptoKeyPair;
                return [
                  new Uint8Array(
                    await subtle.exportKey("raw", pair.publicKey),
                  ),
                  lowOrder
                    ? new Uint8Array(SIZE)
                    : await deriveBits(subtle, pair.privateKey, publicKey),
                ];
              } catch {
                // Not all of X25519 there: a scalar of this side, as below.
              }
            }
            k = seed === undefined
              ? randomBytes(SIZE)
              : copyOf(seed, SIZE, "seed");
            // Where the public key is not in the Web Cryptography API, the
            // scalar is not put there either: it would have nothing to
            // multiply.
            const scalar = await scalarOf(
              k,
              publicKey === undefined ? withoutSubtle(route) : route,
            );
            try {
              return [await scalar.mul(base()), await scalar.mul(u, publicKey)];
            } finally {
              scalar.destroy();
            }
          } catch (e: unknown) {
            throw new HybridKemError(e);
          } finally {
            k?.fill(0);
          }
        },
      };
    } catch (e: unknown) {
      throw new HybridKemError(e);
    }
  },
  { hybrid: MLKEM768_X25519 },
);

/**
 * Creates a decapsulator of X25519 as the traditional component of
 * MLKEM768-X25519: pass it to {@link hybridKemDecap}, with
 * `createMlKem768Decapsulator` of `@webpqc/mlkem`.
 *
 * It uses X25519 of the Web Cryptography API, and the option `fallback`
 * where that is not there to use: see {@link X25519Options}.
 *
 * It is a component of the hybrid KEM, and not a KEM to use by itself: what
 * it decapsulates is the output of X25519 as it is.
 *
 * @param seed A 32-octet seed, which is the scalar.
 * @param opts Options: see {@link X25519Options}.
 * @returns A promise that resolves to a decapsulator, which has the public
 *   key of the seed.
 * @throws {HybridKemError} If the seed or the options are not valid, or
 *   X25519 is not available.
 */
export const createX25519Decapsulator: CreateTraditionalDecapsulator<
  X25519Options
> = /* @__PURE__ */ Object.assign(
  async (
    seed: Uint8Array,
    opts?: X25519Options,
  ): Promise<TraditionalDecapsulator> => {
    let k: Uint8Array | undefined;
    try {
      // The options are read only once, here, and so is the key.
      const route = routeOf(opts);
      k = copyOf(seed, SIZE, "seed");
      const scalar = await scalarOf(k, route);
      const DESTROYED = "the decapsulator has been destroyed";
      let destroyed = false;
      try {
        return {
          publicKey: await scalar.mul(base()),
          decap: async (ct: Uint8Array): Promise<Uint8Array> => {
            try {
              if (destroyed) {
                throw new Error(DESTROYED);
              }
              return await scalar.mul(copyOf(ct, SIZE, "ct"));
            } catch (e: unknown) {
              // What fails after destroy() fails for it.
              throw new HybridKemError(destroyed ? DESTROYED : e);
            }
          },
          destroy: (): void => {
            destroyed = true;
            scalar.destroy();
          },
        };
      } catch (e: unknown) {
        scalar.destroy();
        throw e;
      }
    } catch (e: unknown) {
      throw new HybridKemError(e);
    } finally {
      k?.fill(0);
    }
  },
  { hybrid: MLKEM768_X25519 },
);
