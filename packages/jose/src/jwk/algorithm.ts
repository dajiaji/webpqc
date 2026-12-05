import { JoseError } from "../errors.ts";
import type { AkpAlgorithm } from "./types.ts";

/**
 * Checks a size of an algorithm: a non-negative integer.
 */
function sizeOf(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new JoseError(
      `${name} of the algorithm must be a non-negative integer`,
    );
  }
  return value;
}

/**
 * Checks an algorithm, which may be anything from a caller without the
 * types, and gives what it has, each read once.
 *
 * The name is a non-empty string, which a JWK of no algorithm, or of any,
 * could not be taken for. The sizes are non-negative integers: one which is
 * not would decode a key of another size than it, e.g. of 1 octet for 1.5.
 *
 * @throws {JoseError} if the algorithm is not such an object.
 */
export function algorithmOf(
  alg: AkpAlgorithm,
): { name: string; pubSize: number; privSize: number } {
  if (typeof alg !== "object" || alg === null) {
    throw new JoseError("alg must be an algorithm, such as ML_DSA_65");
  }
  const name = alg.alg;
  if (typeof name !== "string" || name === "") {
    throw new JoseError('"alg" of the algorithm must be a non-empty string');
  }
  return {
    name,
    pubSize: sizeOf(alg.pubSize, "pubSize"),
    privSize: sizeOf(alg.privSize, "privSize"),
  };
}
