// What reads the tokens of "v5.public", with ML-DSA which it is given.
import { type CreateMlDsaVerifier, createV5Verifier } from "../../../mod.ts";

export async function read(
  key: string,
  createVerifier: CreateMlDsaVerifier,
  token: string,
): Promise<Uint8Array> {
  const verifier = await createV5Verifier(key, createVerifier);
  return (await verifier.verify(token)).payload;
}
