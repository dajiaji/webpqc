import { optionsOf } from "../options.ts";
import type { PasetoSigner } from "../types.ts";
import type { PasetoClaims, PasetoClaimsSignOptions } from "./types.ts";
import { payloadOf } from "./write.ts";

/**
 * Signs the claims of a token, and gives the token: `sign` of the signer, of
 * the claims as JSON. The claims are not encrypted: who has the token reads
 * them.
 *
 * The registered claims have to be of their types, which
 * {@link verifyClaims} checks: see {@link PasetoClaims}. Claims which have
 * no "exp" are given one, of an hour from now, or of the option `expiresIn`:
 * a token which never expires is made only with the option `nonExpiring`. No
 * other claim is added.
 *
 * The claims may not have "toJSON", which `JSON.stringify` would call, to
 * write what it gives in place of them, nor, at any depth, a member named
 * "__proto__" or a lone surrogate, which {@link verifyClaims} rejects. Only
 * the claims which the object has itself are written: nothing of its
 * prototype.
 *
 * @param signer What signs with the private key: see {@link PasetoSigner}.
 * @param claims The claims.
 * @param opts Options: see {@link PasetoClaimsSignOptions}.
 * @returns A promise that resolves to the token.
 * @throws {PasetoError} if the claims are not an object which JSON can
 *   represent, have a registered claim which is not of its type, or have
 *   "toJSON", "__proto__" or a lone surrogate, if an option is not valid, or
 *   for what `sign` of the signer throws for.
 *
 * @example
 *
 * ```ts
 * import {
 *   createV6Signer,
 *   encodeV6SecretKey,
 *   signClaims,
 * } from "@webpqc/paseto";
 * import {
 *   createMlDsa44Signer,
 *   deriveMlDsa44KeyPair,
 *   generateMlDsa44KeyPair,
 *   mlDsa44KeyGen,
 *   mlDsa44Sign,
 * } from "@webpqc/mldsa";
 *
 * const [_pk, sk] = await generateMlDsa44KeyPair({ fallback: mlDsa44KeyGen });
 * const signer = await createV6Signer(
 *   encodeV6SecretKey(sk),
 *   (seed) => deriveMlDsa44KeyPair(seed, { fallback: mlDsa44KeyGen }),
 *   (sk) => createMlDsa44Signer(sk, { fallback: mlDsa44Sign }),
 * );
 * const token = await signClaims(
 *   signer,
 *   { iss: "https://issuer.example", sub: "alice" },
 *   { footer: new TextEncoder().encode('{"kid":"my-key"}') },
 * );
 * signer.destroy();
 * ```
 */
export async function signClaims(
  signer: PasetoSigner,
  claims: PasetoClaims,
  opts?: PasetoClaimsSignOptions,
): Promise<string> {
  // The options are read as the own ones alone, also by the signer.
  return await signer.sign(payloadOf(claims, optionsOf(opts)), opts);
}
