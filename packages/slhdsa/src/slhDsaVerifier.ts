/**
 * This implementation follows NIST FIPS 205.
 */
import { SlhDsaError } from "./errors.ts";
import type { SlhDsaHashClass } from "./hash.ts";
import type {
  SlhDsaVerifierInterface,
  SlhDsaVerifyOptions,
} from "./interfaces.ts";
import type { SlhDsaParams } from "./params.ts";
import { SlhDsaBase } from "./slhDsaBase.ts";
import {
  assertBytes,
  byteLengthOf,
  checkContext,
  copyBytes,
  ownOption,
} from "./utils.ts";

/**
 * Verification of SLH-DSA.
 *
 * An instance holds a public key, which verifies any number of signatures.
 * Use one of the factory functions to create an instance, e.g.
 * `createSlhDsaShake128sVerifier`.
 */
export class SlhDsaVerifier extends SlhDsaBase
  implements SlhDsaVerifierInterface {
  // The public key which the instance holds: a copy of the one given.
  protected _pk: Uint8Array;

  constructor(params: SlhDsaParams, Hash: SlhDsaHashClass) {
    super(params, Hash);
    this._pk = new Uint8Array(this._pkSize);
  }

  /** Verifies a signature: resolves to true if the signature is valid. */
  // deno-lint-ignore require-await
  async verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): Promise<boolean> {
    try {
      // The option is read first. A getter of it is code of the caller,
      // which must not run between the validation of the arguments and
      // their use: it could detach the message, which would then be
      // verified as an empty one.
      const context = ownOption(opts, "context");
      assertBytes(sig, "sig");
      assertBytes(msg, "msg");
      const ctx = checkContext(context);
      // A signature of an incorrect length is rejected, before hashing the
      // message.
      if (byteLengthOf(sig) !== this._sigSize) {
        return false;
      }
      // The signature is verified from a copy, which is a plain Uint8Array
      // with the octets which were there when it was made: see copyBytes().
      // Nothing of the object given is called, such as subarray() of a
      // subclass, which could give other octets than the ones it has.
      sig = copyBytes(sig);
      const result = this._verifyInternal(sig, this._formatMessage(msg, ctx));
      return result;
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      // do not leave message-derived data behind
      this._zero();
    }
  }

  /**
   * Creates a verifier which holds a copy of a public key.
   * @internal
   */
  static _create(
    params: SlhDsaParams,
    Hash: SlhDsaHashClass,
    pk: Uint8Array,
  ): SlhDsaVerifier {
    try {
      const verifier = new SlhDsaVerifier(params, Hash);
      verifier._importKey(pk);
      return verifier;
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    }
  }

  /**
   * Holds a copy of a public key, after validating its type and length.
   * @internal
   */
  protected _importKey(pk: Uint8Array): void {
    assertBytes(pk, "pk");
    if (byteLengthOf(pk) !== this._pkSize) {
      throw new Error("invalid public key");
    }
    this._pk.set(pk);
  }

  /**
   * slh_verify_internal (FIPS 205, Algorithm 20), for a message given as the
   * parts to be hashed one after another.
   *
   * It verifies with the public key which the instance holds. The caller
   * must have validated the type of the arguments, and must call _zero()
   * afterwards.
   * @internal
   */
  protected _verifyInternal(sig: Uint8Array, msgParts: Uint8Array[]): boolean {
    return this._verifyWith(this._pk, sig, msgParts);
  }
}
