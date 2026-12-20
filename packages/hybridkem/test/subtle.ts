// Counts and fakes the calls of the Web Cryptography API for the algorithms
// of a test. Call restore() after each test which uses it.

export type Method =
  | "importKey"
  | "exportKey"
  | "generateKey"
  | "getPublicKey"
  | "deriveBits"
  | "sign"
  | "verify"
  | "encapsulateBits"
  | "decapsulateBits";
type Fn = (...args: unknown[]) => Promise<unknown>;

const METHODS: Method[] = [
  "importKey",
  "exportKey",
  "generateKey",
  "getPublicKey",
  "deriveBits",
  "sign",
  "verify",
  "encapsulateBits",
  "decapsulateBits",
];
const proto = SubtleCrypto.prototype as unknown as Record<
  Method,
  Fn | undefined
>;
const originals = Object.fromEntries(
  METHODS.map((m) => [m, proto[m]]),
) as Record<Method, Fn | undefined>;

/** The name of the algorithm which a call is for. */
function nameOf(method: Method, args: unknown[]): string {
  const alg = method === "importKey"
    ? args[2]
    : method === "exportKey"
    ? (args[1] as { algorithm?: unknown } | undefined)?.algorithm
    : method === "getPublicKey"
    ? (args[0] as { algorithm?: unknown } | undefined)?.algorithm
    : args[0];
  return typeof alg === "string"
    ? alg
    : (alg as { name?: string } | undefined)?.name ?? "";
}

/**
 * Counts the calls of a method of SubtleCrypto for the algorithms which
 * `match` tells, and fakes them if `fake` is given.
 */
export function stub(
  method: Method,
  match: (name: string) => boolean,
  fake?: (args: unknown[]) => Promise<unknown>,
): { calls: number } {
  const counter = { calls: 0 };
  // What is there now: stubs of a method for other algorithms add up.
  const current = proto[method];
  proto[method] = function (this: SubtleCrypto, ...args: unknown[]) {
    if (!match(nameOf(method, args))) {
      if (current === undefined) {
        return Promise.reject(new TypeError(`no ${method}`));
      }
      return current.apply(this, args);
    }
    counter.calls++;
    if (fake !== undefined) return fake(args);
    if (current === undefined) {
      return Promise.reject(new TypeError(`no ${method}`));
    }
    return current.apply(this, args);
  };
  return counter;
}

/** Takes a method of SubtleCrypto away, as a runtime which has none. */
export function remove(method: Method): void {
  proto[method] = undefined;
}

/** The method of the runtime, whatever a stub has replaced it with. */
export function original(method: Method): Fn | undefined {
  return originals[method];
}

/** Puts the methods of the runtime back. */
export function restore(): void {
  for (const method of METHODS) {
    if (originals[method] === undefined) {
      delete proto[method];
    } else {
      proto[method] = originals[method];
    }
  }
}

/** What a runtime without the algorithm throws. */
export function notSupported(): Promise<never> {
  return Promise.reject(new DOMException("no", "NotSupportedError"));
}
