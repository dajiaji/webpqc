// What reads the tokens of "v6.public", with ML-DSA which it is given.
import { type CreateMlDsaVerifier, createV6Verifier } from "../../../mod.ts";

export async function read(
  key: string,
  createVerifier: CreateMlDsaVerifier,
  token: string,
): Promise<Uint8Array> {
  const verifier = await createV6Verifier(key, createVerifier);
  return (await verifier.verify(token)).payload;
}
