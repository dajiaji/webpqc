import { testVectorPath } from "./utils.ts";

/**
 * A test of the test vectors of PASETO (paseto-standard/test-vectors). See
 * ./vectors/README.md.
 */
export interface Vector {
  name: string;
  "expect-fail": boolean;
  /** "local": the symmetric key, in hexadecimal. */
  key?: string;
  /** "local": the nonce, in hexadecimal. */
  nonce?: string;
  /** "public": the private key, which is the seed, in hexadecimal. */
  "secret-key"?: string;
  /** "public": the public key, in hexadecimal. */
  "public-key"?: string;
  /** "public": `rnd` of FIPS 204 which the token is signed with. */
  "signing-randomness"?: string;
  token: string;
  /** The payload, or null for a token which is to be rejected. */
  payload: string | null;
  footer: string;
  "implicit-assertion": string;
  /** What is wrong with a token which is to be rejected. */
  comment?: string;
}

/** Reads the test vectors of a version: "v5" or "v6". */
export async function loadVectors(version: string): Promise<Vector[]> {
  const data = await Deno.readTextFile(
    `${testVectorPath()}/${version}.json`,
  );
  return (JSON.parse(data) as { tests: Vector[] }).tests;
}

/**
 * A test of the test vectors of PASERK (paseto-standard/test-vectors) of a
 * type which is a key as it is: "local", "secret" or "public". See
 * ./vectors/README.md.
 */
export interface KeyVector {
  name: string;
  "expect-fail": boolean;
  /** The octets of the key, in hexadecimal, or null for what is no key. */
  key: string | null;
  /** The PASERK, or what is to be rejected for one. */
  paserk: string;
  /** "secret": the seed, in hexadecimal, which is the key. */
  seed?: string;
  /** "secret": the public key of the seed, in hexadecimal. */
  "public-key"?: string;
  /** What is wrong with what is to be rejected. */
  comment?: string;
}

/**
 * Reads the test vectors of the keys of a type of a version.
 *
 * @param version The version: "v5" or "v6".
 * @param type The type of PASERK: "local", "secret" or "public".
 */
export async function loadKeyVectors(
  version: string,
  type: string,
): Promise<KeyVector[]> {
  const data = await Deno.readTextFile(
    `${testVectorPath()}/paserk/k${version.slice(1)}.${type}.json`,
  );
  return (JSON.parse(data) as { tests: KeyVector[] }).tests;
}
