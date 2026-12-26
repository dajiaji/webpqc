/** An invalid COSE key, message, signature or claim. */
export class CoseError extends Error {
  override name = "CoseError";
}

export function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new CoseError(message);
}

export function bytes(value: unknown, name: string, size?: number): Uint8Array {
  check(
    value instanceof Uint8Array &&
      (size === undefined || value.length === size),
    "invalid " + name,
  );
  return value;
}

/** The octets which are really there, whatever a subclass gives as length. */
export function size(value: Uint8Array): number {
  try {
    return Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      "length",
    )!.get!.call(value);
  } catch {
    throw new CoseError("invalid byte array");
  }
}

/** Read options without inheriting values from Object.prototype. */
export function own<T, K extends keyof T>(
  obj: T | undefined,
  key: K,
): T[K] | undefined {
  return obj != null && Object.prototype.hasOwnProperty.call(obj, key)
    ? obj[key]
    : undefined;
}
