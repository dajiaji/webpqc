import { HybridKemError } from "./errors.ts";
import type {
  KemCreateOptions,
  KemEncapOptions,
  KemEncapsulator,
  TraditionalDecapsulator,
} from "./interfaces.ts";
import { subtleOf } from "./native.ts";
import { copyOf, ownOption } from "./utils.ts";

/**
 * A curve of ECDH as the traditional component of a hybrid KEM
 * (draft-irtf-cfrg-concrete-hybrid-kems, Section 3.1.1). A scalar is as long
 * as the order, and a point is in the uncompressed form.
 */
export interface Curve {
  /** The name of the curve in the Web Cryptography API. */
  readonly name: string;
  /** The seed of a scalar, in octets. */
  readonly seedSize: number;
  /** The order of the group, in hexadecimal. */
  readonly order: string;
  /** PrivateKeyInfo of a private key, up to the scalar, in hexadecimal. */
  readonly pkcs8: string;
  /** The base point in the compressed form, in hexadecimal. */
  readonly base: string;
}

/** Writes the octets of `hex` at the beginning of `out`. */
function put(hex: string, out: Uint8Array): void {
  for (let i = 0; 2 * i < hex.length; i++) {
    out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  }
}

/** The size of a scalar, in octets. */
const scalarSizeOf = (c: Curve): number => c.order.length / 2;

/** The size of a point in the uncompressed form, in octets. */
const pointSizeOf = (c: Curve): number => 1 + c.order.length;

/** The Web Cryptography API, which ECDH is only in. */
function ecdhSubtleOf(
  c: Curve,
  opts: KemCreateOptions | undefined,
): SubtleCrypto {
  const subtle = subtleOf(ownOption(opts, "useWebCrypto"));
  if (subtle === undefined) {
    throw new Error(`ECDH with ${c.name} needs the Web Cryptography API`);
  }
  return subtle;
}

/**
 * RandomScalar: the first of the octet strings of the seed, each as long as
 * a scalar, which is as a big-endian integer neither zero nor the order or
 * more. The caller erases it.
 */
function randomScalar(c: Curve, seed: Uint8Array): Uint8Array {
  const n = scalarSizeOf(c);
  for (let start = 0; start + n <= seed.length; start += n) {
    // Whether the candidate is less than the order, and whether it is not
    // zero, without a branch on its octets.
    let borrow = 0;
    let nonZero = 0;
    for (let i = n - 1; i >= 0; i--) {
      const v = seed[start + i];
      nonZero |= v;
      borrow = (v - parseInt(c.order.slice(2 * i, 2 * i + 2), 16) - borrow) >>>
        31;
    }
    if (borrow === 1 && nonZero !== 0) {
      return seed.slice(start, start + n);
    }
  }
  throw new Error("Rejection sampling failed");
}

/**
 * The scalar as a private key in the Web Cryptography API: of ECDH, or of
 * ECDSA, which has the same keys.
 */
async function importScalar(
  subtle: SubtleCrypto,
  c: Curve,
  scalar: Uint8Array,
  extractable = false,
  name = "ECDH",
): Promise<CryptoKey> {
  const offset = c.pkcs8.length / 2;
  const der = new Uint8Array(offset + scalar.length);
  put(c.pkcs8, der);
  der.set(scalar, offset);
  try {
    return await subtle.importKey(
      "pkcs8",
      der,
      { name, namedCurve: c.name },
      extractable,
      [name === "ECDH" ? "deriveBits" : "sign"],
    );
  } finally {
    der.fill(0);
  }
}

/**
 * The public key of a scalar, as a point. It is taken out of the JWK of the
 * private key: `getPublicKey` of the Web Cryptography API is not in all of
 * the runtimes, and Node.js warns for it where it is experimental.
 */
async function publicKeyOf(
  subtle: SubtleCrypto,
  c: Curve,
  scalar: Uint8Array,
): Promise<Uint8Array> {
  let jwk: JsonWebKey;
  try {
    jwk = await subtle.exportKey(
      "jwk",
      await importScalar(subtle, c, scalar, true),
    );
  } catch {
    // Firefox has no JWK of a private key which came without its public key.
    return await publicKeyBySignature(subtle, c, scalar);
  }
  const { kty, crv, x, y } = jwk;
  return new Uint8Array(
    await subtle.exportKey(
      "raw",
      await subtle.importKey(
        "jwk",
        { kty, crv, x, y },
        { name: "ECDH", namedCurve: c.name },
        true,
        [],
      ),
    ),
  );
}

/**
 * The public key of a scalar, for a runtime which does not tell it: ECDH
 * with the base point gives its x-coordinate, which two points have, and the
 * public key is the one of them that verifies a signature of ECDSA by the
 * scalar. The signature is not given to anybody. It takes several times as
 * long as the JWK does.
 */
async function publicKeyBySignature(
  subtle: SubtleCrypto,
  c: Curve,
  scalar: Uint8Array,
): Promise<Uint8Array> {
  const ecdsa = { name: "ECDSA", namedCurve: c.name };
  const params = { name: "ECDSA", hash: "SHA-256" };
  // A point in the compressed form: the base point, and then the two points.
  const point = new Uint8Array(1 + scalarSizeOf(c));
  put(c.base, point);
  point.set(
    await deriveBits(
      subtle,
      c,
      await importScalar(subtle, c, scalar),
      await subtle.importKey(
        "raw",
        point,
        { name: "ECDH", namedCurve: c.name },
        false,
        [],
      ),
    ),
    1,
  );
  const message = new Uint8Array(0);
  const signature = await subtle.sign(
    params,
    await importScalar(subtle, c, scalar, false, "ECDSA"),
    message,
  );
  for (const form of [2, 3]) {
    point[0] = form;
    const key = await subtle.importKey("raw", point, ecdsa, true, ["verify"]);
    if (await subtle.verify(params, key, signature, message)) {
      return new Uint8Array(await subtle.exportKey("raw", key));
    }
  }
  throw new Error("the public key of the scalar cannot be derived");
}

/**
 * The point as a public key in the Web Cryptography API. A runtime which
 * does not reject a point which is not on the curve here does so when ECDH
 * is done with it.
 */
function importPoint(
  subtle: SubtleCrypto,
  c: Curve,
  point: Uint8Array,
): Promise<CryptoKey> {
  // The runtimes also take the compressed form, which the length rules out,
  // and some the hybrid form.
  if (point[0] !== 4) {
    throw new Error("a point must be in the uncompressed form");
  }
  return subtle.importKey(
    "raw",
    point as Uint8Array<ArrayBuffer>,
    { name: "ECDH", namedCurve: c.name },
    false,
    [],
  );
}

/** ElementToSharedSecret of ECDH: the x-coordinate. */
async function deriveBits(
  subtle: SubtleCrypto,
  c: Curve,
  privateKey: CryptoKey,
  publicKey: CryptoKey,
): Promise<Uint8Array> {
  return new Uint8Array(
    await subtle.deriveBits(
      { name: "ECDH", public: publicKey },
      privateKey,
      scalarSizeOf(c) * 8,
    ),
  );
}

/**
 * Derives a key pair from a seed: [publicKey, privateKey], which are the
 * point in the uncompressed form and the scalar.
 */
export async function deriveEcdhKeyPair(
  c: Curve,
  seed: Uint8Array,
  opts?: KemCreateOptions,
): Promise<[Uint8Array, Uint8Array]> {
  let copy: Uint8Array | undefined;
  let scalar: Uint8Array | undefined;
  try {
    const subtle = ecdhSubtleOf(c, opts);
    copy = copyOf(seed, c.seedSize, "seed");
    scalar = randomScalar(c, copy);
    return [await publicKeyOf(subtle, c, scalar), scalar];
  } catch (e: unknown) {
    scalar?.fill(0);
    throw new HybridKemError(e);
  } finally {
    copy?.fill(0);
  }
}

/** Creates an encapsulator for a public key: a point. */
export async function createEcdhEncapsulator(
  c: Curve,
  pk: Uint8Array,
  opts?: KemCreateOptions,
): Promise<KemEncapsulator> {
  try {
    const subtle = ecdhSubtleOf(c, opts);
    // The key is read only once, here.
    const publicKey = await importPoint(
      subtle,
      c,
      copyOf(pk, pointSizeOf(c), "pk"),
    );
    return {
      encap: async (o?: KemEncapOptions): Promise<[Uint8Array, Uint8Array]> => {
        let seed: Uint8Array | undefined;
        let scalar: Uint8Array | undefined;
        try {
          let privateKey: CryptoKey;
          let ct: Uint8Array;
          const given = ownOption(o, "seed");
          if (given === undefined) {
            // The private key never leaves the Web Cryptography API.
            const pair = await subtle.generateKey(
              { name: "ECDH", namedCurve: c.name },
              false,
              ["deriveBits"],
            ) as CryptoKeyPair;
            privateKey = pair.privateKey;
            ct = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
          } else {
            seed = copyOf(given, c.seedSize, "seed");
            scalar = randomScalar(c, seed);
            privateKey = await importScalar(subtle, c, scalar);
            ct = await publicKeyOf(subtle, c, scalar);
          }
          return [ct, await deriveBits(subtle, c, privateKey, publicKey)];
        } catch (e: unknown) {
          throw new HybridKemError(e);
        } finally {
          seed?.fill(0);
          scalar?.fill(0);
        }
      },
    };
  } catch (e: unknown) {
    throw new HybridKemError(e);
  }
}

/** Creates a decapsulator for a seed, which has the public key of it. */
export async function createEcdhDecapsulator(
  c: Curve,
  seed: Uint8Array,
  opts?: KemCreateOptions,
): Promise<TraditionalDecapsulator> {
  let copy: Uint8Array | undefined;
  let scalar: Uint8Array | undefined;
  try {
    const subtle = ecdhSubtleOf(c, opts);
    // The key is read only once, here.
    copy = copyOf(seed, c.seedSize, "seed");
    scalar = randomScalar(c, copy);
    let privateKey: CryptoKey | undefined = await importScalar(
      subtle,
      c,
      scalar,
    );
    return {
      publicKey: await publicKeyOf(subtle, c, scalar),
      decap: async (ct: Uint8Array): Promise<Uint8Array> => {
        try {
          if (privateKey === undefined) {
            throw new Error("the decapsulator has been destroyed");
          }
          return await deriveBits(
            subtle,
            c,
            privateKey,
            await importPoint(subtle, c, copyOf(ct, pointSizeOf(c), "ct")),
          );
        } catch (e: unknown) {
          throw new HybridKemError(e);
        }
      },
      destroy: (): void => {
        privateKey = undefined;
      },
    };
  } catch (e: unknown) {
    throw new HybridKemError(e);
  } finally {
    copy?.fill(0);
    scalar?.fill(0);
  }
}
