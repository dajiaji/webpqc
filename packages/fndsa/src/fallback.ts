import { FnDsaError } from "./errors.ts";
import { ownOption } from "./utils.ts";

/** No native path yet. Resolve the supplied operation before reading the key. */
export function requireFallback<F extends { readonly alg: string }>(
  alg: string,
  opts: { fallback?: F; forceFallback?: boolean } | undefined,
  method: keyof F,
): F {
  try {
    if (opts != null && Object.getOwnPropertyDescriptor(opts, "useWebCrypto")) {
      throw new Error(
        "useWebCrypto was removed: use fallback and forceFallback instead",
      );
    }
    const fallback = ownOption(opts, "fallback");
    const force = ownOption(opts, "forceFallback");
    if (force !== undefined && typeof force !== "boolean") {
      throw new Error("forceFallback must be a boolean");
    }
    if (fallback === undefined) {
      if (force) throw new Error("forceFallback needs the option fallback");
      throw new Error(
        `${alg} of the Web Cryptography API is not available: pass the option fallback`,
      );
    }
    if (
      typeof fallback !== "object" || fallback === null ||
      fallback.alg !== alg || typeof fallback[method] !== "function"
    ) {
      throw new Error(`fallback is not the one of ${alg} for the operation`);
    }
    return fallback;
  } catch (e) {
    throw new FnDsaError(e);
  }
}
