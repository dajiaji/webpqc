/**
 * This implementation follows NIST FIPS 205.
 */
import { setLayer } from "./address.ts";
import { SlhDsaError } from "./errors.ts";
import type { SlhDsaHashClass } from "./hash.ts";
import type { SlhDsaCreateOptions } from "./interfaces.ts";
import { generateNativeKeyPair, nativeSubtle } from "./native.ts";
import type { SlhDsaParams } from "./params.ts";
import { SlhDsaTree } from "./slhDsaTree.ts";
import { assertBytes, byteLengthOf, getCrypto, ownOption } from "./utils.ts";

/**
 * Key generation of SLH-DSA.
 *
 * It is a module of its own, and not a part of the signer, so that an
 * application which only generates key pairs does not bundle signing.
 */
class SlhDsaKeyGen extends SlhDsaTree {
  constructor(params: SlhDsaParams, Hash: SlhDsaHashClass) {
    // Only the XMSS tree at the top layer is computed.
    super(params, Hash, params.hPrime);
  }

  /**
   * Clears what key generation leaves behind.
   * @internal
   */
  override _zero(): void {
    super._zero();
  }

  /**
   * slh_keygen_internal (FIPS 205, Algorithm 18).
   *
   * The caller must call _zero() afterwards.
   *
   * @param seed SK.seed || SK.prf || PK.seed, 3n octets.
   * @returns A keypair [publicKey, privateKey].
   * @internal
   */
  _keyGenInternal(seed: Uint8Array): [Uint8Array, Uint8Array] {
    const n = this._n;
    const sk = new Uint8Array(this._skSize);
    sk.set(seed);
    this._h.setKey(sk.subarray(2 * n, 3 * n));
    // PK.root is the root of the XMSS tree at the top layer.
    const adrs = this._adrs;
    adrs.fill(0);
    setLayer(adrs, this._d - 1);
    this._xmssTree(sk.subarray(0, n), 0, undefined, 0, adrs);
    sk.set(this._node, 3 * n);
    return [sk.slice(2 * n), sk];
  }
}

/**
 * Generates a keypair [publicKey, privateKey]: in the Web Cryptography API
 * if it is delegated to and can, and here otherwise.
 * @internal
 */
export async function generateKeyPair(
  params: SlhDsaParams,
  Hash: SlhDsaHashClass,
  opts?: SlhDsaCreateOptions,
): Promise<[Uint8Array, Uint8Array]> {
  let seed: Uint8Array | undefined;
  let keyGen: SlhDsaKeyGen | undefined;
  try {
    const native = await generateNativeKeyPair(
      nativeSubtle(ownOption(opts, "useWebCrypto")),
      params.name,
      params.n,
    );
    if (native !== undefined) return native;
    seed = new Uint8Array(3 * params.n);
    getCrypto().getRandomValues(seed);
    keyGen = new SlhDsaKeyGen(params, Hash);
    return keyGen._keyGenInternal(seed);
  } catch (e: unknown) {
    throw new SlhDsaError(e);
  } finally {
    // the seed has SK.seed and SK.prf, so do not leave it behind
    seed?.fill(0);
    keyGen?._zero();
  }
}

/**
 * Derives a keypair [publicKey, privateKey] deterministically from a
 * 3n-octet seed (`SK.seed || SK.prf || PK.seed` in FIPS 205).
 * @internal
 */
// deno-lint-ignore require-await
export async function deriveKeyPair(
  params: SlhDsaParams,
  Hash: SlhDsaHashClass,
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  let keyGen: SlhDsaKeyGen | undefined;
  try {
    assertBytes(seed, "seed");
    if (byteLengthOf(seed) !== 3 * params.n) {
      throw new Error(`seed must be ${3 * params.n} bytes in length`);
    }
    keyGen = new SlhDsaKeyGen(params, Hash);
    return keyGen._keyGenInternal(seed);
  } catch (e: unknown) {
    throw new SlhDsaError(e);
  } finally {
    keyGen?._zero();
  }
}
