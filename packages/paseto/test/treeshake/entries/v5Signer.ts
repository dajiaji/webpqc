// What issues the tokens of "v5.public", with ML-DSA which it is given.
import {
  type CreateMlDsaSigner,
  createV5Signer,
  type DeriveMlDsaKeyPair,
} from "../../../mod.ts";

export async function issue(
  key: string,
  deriveKeyPair: DeriveMlDsaKeyPair,
  createSigner: CreateMlDsaSigner,
  payload: Uint8Array,
): Promise<string> {
  const signer = await createV5Signer(key, deriveKeyPair, createSigner);
  return await signer.sign(payload);
}
