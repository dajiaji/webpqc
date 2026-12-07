import { testVectorPath } from "./utils.ts";

/** A test vector of draft-irtf-cfrg-concrete-hybrid-kems, Appendix B. */
export interface Vector {
  seed: string;
  randomness: string;
  encapsulation_key: string;
  decapsulation_key: string;
  decapsulation_key_pq: string;
  decapsulation_key_t: string;
  ciphertext: string;
  shared_secret: string;
}

/** The test vectors of a hybrid KEM: see ./vectors/README.md. */
export async function loadVectors(name: string): Promise<Vector[]> {
  const { vectors } = JSON.parse(
    await Deno.readTextFile(`${testVectorPath()}/${name}.json`),
  );
  return vectors;
}
