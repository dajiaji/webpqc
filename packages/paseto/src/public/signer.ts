// What signs and what verifies are separate modules: an application which
// only verifies tokens does not bundle what signs them.

import { asciiOf, bytesOf, concat, sizeOfBytes } from "../bytes.ts";
import { PasetoError } from "../errors.ts";
import { keyOf } from "../key/read.ts";
import { pae } from "../pae.ts";
import { tokenOf, writeOptionsOf } from "../token/write.ts";
import type {
  CreateMlDsaSigner,
  DeriveMlDsaKeyPair,
  MlDsaSigner,
  PasetoSigner,
  PasetoSignOptions,
} from "../types.ts";

/** The size of a private key, which is the seed of ML-DSA, in octets. */
const SEED_SIZE = 32;

/**
 * Creates what signs the tokens of the purpose "public" of a version.
 *
 * @param version The version: e.g. "v5".
 * @param alg The parameter set of ML-DSA of the version: e.g. "ML-DSA-87".
 * @param pkSize The size of its public key, in octets.
 * @param sigSize The size of its signature, in octets.
 * @param key The private key: the PASERK of the type "secret" of the
 *   version, which has the seed.
 * @param deriveKeyPair The function of the parameter set which derives a
 *   key pair.
 * @param createSigner The function of the parameter set which creates a
 *   signer.
 * @throws {PasetoError} if the key is not the PASERK of a seed of 32 octets
 *   of the version, or if the functions are not the ones of the parameter
 *   set.
 */
export async function signerOf(
  version: string,
  alg: string,
  pkSize: number,
  sigSize: number,
  key: unknown,
  deriveKeyPair: DeriveMlDsaKeyPair,
  createSigner: CreateMlDsaSigner,
): Promise<PasetoSigner> {
  // The seed, in an array of its own, which is erased below.
  const sk = keyOf(key, version, "secret", SEED_SIZE);
  // A copy of the seed for what derives the key pair, which may give the
  // array which it is given back as the private key: it is erased below, and
  // the seed would be zeros for the signer, which would be created for them.
  const seed = sk.slice();
  let pk: Uint8Array;
  let held: MlDsaSigner | undefined;
  try {
    // The public key is the one of the seed, and not one which the
    // application gives: the tokens are signed together with it.
    const pair = await deriveKeyPair(seed);
    const derived = pair?.[0];
    // The other of the pair is the private key, which is not needed.
    if (sizeOfBytes(pair?.[1]) >= 0) {
      pair[1].fill(0);
    }
    if (sizeOfBytes(derived) !== pkSize) {
      throw new PasetoError(
        `deriveKeyPair must give a public key of ${alg} (${pkSize} octets)`,
      );
    }
    pk = bytesOf(derived, "pk");
    held = await createSigner(sk);
  } finally {
    sk.fill(0);
    seed.fill(0);
  }
  // The algorithm is bound to the key: a signer of another parameter set
  // makes no token of the version.
  if (held?.alg !== alg) {
    held?.destroy?.();
    throw new PasetoError(`createSigner must give a signer of ${alg}`);
  }
  const header = `${version}.public.`;
  // Nothing but what the interface has is given: who is given the instance
  // can neither reach the signer of ML-DSA nor replace what handles it.
  return Object.freeze({
    version,
    purpose: "public" as const,
    sign: async (
      payload: Uint8Array,
      opts?: PasetoSignOptions,
    ): Promise<string> => {
      if (held === undefined) {
        throw new PasetoError("the signer is destroyed");
      }
      const { footer, implicit } = writeOptionsOf(opts);
      const m = bytesOf(payload, "payload");
      // The signer gets the message alone: no context string.
      const sig = await held.sign(
        pae([pk, asciiOf(header), m, footer, implicit]),
      );
      // e.g. not the ArrayBuffer which the Web Cryptography API gives.
      if (sizeOfBytes(sig) !== sigSize) {
        throw new PasetoError(
          `the signature must be a Uint8Array of ${sigSize} octets`,
        );
      }
      return tokenOf(header, concat(m, sig), footer);
    },
    destroy: (): void => {
      held?.destroy?.();
      held = undefined;
    },
  });
}
