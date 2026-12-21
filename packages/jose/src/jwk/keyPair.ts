import { sizeOfBytes } from "../bytes.ts";
import { JoseError } from "../errors.ts";
import { ownOf } from "../own.ts";
import { decodePrivateJwk } from "./decode.ts";
import type { AkpAlgorithm } from "./types.ts";

/**
 * Whether a value is a Uint8Array which has the same octets as a key, which
 * it tells without stopping at the first one which differs.
 */
function isKey(value: unknown, key: Uint8Array): boolean {
  const size = sizeOfBytes(value);
  if (size !== key.length) {
    return false;
  }
  const bytes = value as Uint8Array;
  let diff = 0;
  for (let i = 0; i < size; i++) {
    diff |= bytes[i] ^ key[i];
  }
  return diff === 0;
}

/**
 * Takes the key pair out of a JWK of the key type "AKP" (RFC 9964) which has
 * the private key, and checks that "pub" is the public key of "priv".
 *
 * The JWK is checked as {@link importPrivateJwk} checks it. Then the key pair
 * is derived from the private key with `deriveKeyPair`, a function of the
 * package of the algorithm, which this package does not have: it has to give
 * the public key which "pub" has and the private key which "priv" has. A JWK
 * which has the public key of another key pair would otherwise be taken for
 * one key pair, whose public key would verify nothing which it signs (RFC
 * 9964, Section 7.4).
 *
 * The private key of ML-DSA and of ML-KEM is the seed, which their functions
 * which derive a key pair take, e.g. `deriveMlDsa65KeyPair`. The one of
 * SLH-DSA is `SK.seed || SK.prf || PK.seed || PK.root`, whose first three
 * quarters are the seed: e.g.
 * `(sk) => deriveSlhDsaShake128sKeyPair(sk.subarray(0, 48))`, which checks
 * "PK.root" of "priv" as well. Deriving a key pair costs what generating one
 * does, which is much for SLH-DSA of the parameter sets "s".
 *
 * `deriveKeyPair` is given a copy of the private key, which is filled with
 * zeros afterwards, as is the private key which it gives.
 *
 * @param alg The algorithm which the key has to be for, such as
 *   {@link ML_DSA_65}.
 * @param jwk The JWK, e.g. the result of `JSON.parse`.
 * @param deriveKeyPair Derives the key pair [publicKey, privateKey] of the
 *   algorithm from a private key, or gives a promise of it.
 * @returns A promise that resolves to the key pair [publicKey, privateKey].
 * @throws {JoseError} if the JWK is not a private key of the algorithm, if
 *   `deriveKeyPair` is not a function, or if it does not give the keys of the
 *   JWK. What it throws is thrown as it is.
 *
 * @example
 *
 * ```ts
 * import { ML_DSA_65, importKeyPairJwk } from "@webpqc/jose";
 * import {
 *   createMlDsa65Signer,
 *   deriveMlDsa65KeyPair,
 *   mlDsa65KeyGen,
 *   mlDsa65Sign,
 * } from "@webpqc/mldsa";
 *
 * async function sign(jwk: unknown, msg: Uint8Array) {
 *   const [_pk, sk] = await importKeyPairJwk(
 *     ML_DSA_65,
 *     jwk,
 *     (seed) => deriveMlDsa65KeyPair(seed, { fallback: mlDsa65KeyGen }),
 *   );
 *   const signer = await createMlDsa65Signer(sk, { fallback: mlDsa65Sign });
 *   sk.fill(0);
 *   const sig = await signer.sign(msg);
 *   signer.destroy();
 *   return sig;
 * }
 * ```
 */
export async function importKeyPairJwk(
  alg: AkpAlgorithm,
  jwk: unknown,
  deriveKeyPair: (
    privateKey: Uint8Array,
  ) => [Uint8Array, Uint8Array] | Promise<[Uint8Array, Uint8Array]>,
): Promise<[Uint8Array, Uint8Array]> {
  const [pk, sk] = decodePrivateJwk(alg, jwk);
  const copy = sk.slice();
  let derivedSk: unknown;
  let ok = false;
  try {
    if (typeof deriveKeyPair !== "function") {
      throw new JoseError("deriveKeyPair must be a function");
    }
    const derived: unknown = await deriveKeyPair(copy);
    // Each key is read once, and not with the iterator of what is given,
    // which might be anything. The private key first, so that it is erased
    // even if reading the public key throws.
    const isPair = Array.isArray(derived);
    derivedSk = isPair ? ownOf(derived, "1") : undefined;
    const derivedPk = isPair ? ownOf(derived, "0") : undefined;
    ok = isKey(derivedPk, pk) && isKey(derivedSk, sk);
  } finally {
    // Whatever is thrown on the way: the copy, and the private key which is
    // derived, are no longer needed, nor is the private key of the JWK if it
    // is not returned.
    copy.fill(0);
    if (sizeOfBytes(derivedSk) >= 0) {
      Uint8Array.prototype.fill.call(derivedSk as Uint8Array, 0);
    }
    if (!ok) {
      sk.fill(0);
    }
  }
  if (!ok) {
    throw new JoseError('"pub" must be the public key of "priv"');
  }
  return [pk, sk];
}
