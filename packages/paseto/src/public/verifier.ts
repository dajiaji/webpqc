// See the comment at the top of ./signer.ts.

import { asciiOf } from "../bytes.ts";
import { PasetoError } from "../errors.ts";
import { keyOf } from "../key/read.ts";
import { pae } from "../pae.ts";
import { partsOf, readOptionsOf } from "../token/read.ts";
import type {
  CreateMlDsaVerifier,
  PasetoVerifier,
  PasetoVerifyOptions,
  PasetoVerifyResult,
} from "../types.ts";

/**
 * Creates what verifies the tokens of the purpose "public" of a version.
 *
 * @param version The version: e.g. "v5".
 * @param alg The parameter set of ML-DSA of the version: e.g. "ML-DSA-87".
 * @param pkSize The size of its public key, in octets.
 * @param sigSize The size of its signature, in octets.
 * @param key The public key: the PASERK of the type "public" of the
 *   version.
 * @param createVerifier The function of the parameter set which creates a
 *   verifier.
 * @throws {PasetoError} if the key is not the PASERK of a public key of
 *   `pkSize` octets of the version, or if the function is not the one of the
 *   parameter set.
 */
export async function verifierOf(
  version: string,
  alg: string,
  pkSize: number,
  sigSize: number,
  key: unknown,
  createVerifier: CreateMlDsaVerifier,
): Promise<PasetoVerifier> {
  // The public key which the tokens are verified together with, and a copy
  // of it for the verifier.
  const pk = keyOf(key, version, "public", pkSize);
  const verifier = await createVerifier(pk.slice());
  // The algorithm is bound to the key: a verifier of another parameter set
  // verifies no token of the version.
  if (verifier?.alg !== alg) {
    throw new PasetoError(`createVerifier must give a verifier of ${alg}`);
  }
  const header = `${version}.public.`;
  // Nothing but what the interface has is given, as of a signer.
  return Object.freeze({
    version,
    purpose: "public" as const,
    verify: async (
      token: string,
      opts?: PasetoVerifyOptions,
    ): Promise<PasetoVerifyResult> => {
      const options = readOptionsOf(opts);
      // A body is at least a signature: the payload may be empty.
      const { body, footer } = partsOf(token, header, sigSize, options);
      const payload = body.slice(0, body.length - sigSize);
      const sig = body.subarray(body.length - sigSize);
      // The verifier gets the signature and the message alone: no context
      // string. Nothing but true is a valid signature: not what is only
      // truthy.
      if (
        await verifier.verify(
          sig,
          pae([pk, asciiOf(header), payload, footer, options.implicit]),
        ) !== true
      ) {
        throw new PasetoError("the signature is not valid");
      }
      return { payload, footer };
    },
  });
}
