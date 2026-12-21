import type { HybridKemParams } from "./interfaces.ts";

// The getters of %TypedArray%.prototype, which a value or a subclass of
// Uint8Array cannot override, and which also work across realms.
const typedArrayName = /* @__PURE__ */ (() =>
  Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(Uint8Array.prototype),
    Symbol.toStringTag,
  )!.get as (this: unknown) => string | undefined)();
const typedArrayByteLength =
  /* @__PURE__ */ (() =>
    Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      "byteLength",
    )!.get as (this: unknown) => number)();

/**
 * Copies an argument which must be a Uint8Array of `size` octets to a plain
 * Uint8Array of its own buffer, which does not change while it is in use. The
 * argument is read only once, here.
 *
 * The length is checked before the copy, so that an argument of another size,
 * however large, is not copied, and after it, as a buffer may be resized in
 * between.
 */
export function copyOf(
  value: Uint8Array,
  size: number,
  name: string,
): Uint8Array {
  if (typedArrayName.call(value) !== "Uint8Array") {
    throw new Error(`${name} must be a Uint8Array`);
  }
  if (typedArrayByteLength.call(value) === size) {
    const copy = new Uint8Array(value);
    if (copy.byteLength === size) return copy;
    copy.fill(0);
  }
  throw new Error(`${name} must be ${size} octets in length`);
}

/**
 * Reads an option which the object has itself, and not one which it
 * inherits.
 *
 * The options of a call are the object's own properties alone. One of its
 * prototype, e.g. of `Object.prototype` which something else has polluted,
 * would otherwise be taken for an option which the caller gave: a `seed` of
 * an encapsulation which was given none, which whoever put it there knows,
 * or an `x25519` which is given the private keys.
 *
 * @param opts The options, if any.
 * @param name The name of the option.
 * @returns The value, or `undefined` if the object does not have it itself.
 */
export function ownOption<T extends object, K extends keyof T & string>(
  opts: T | undefined,
  name: K,
): T[K] | undefined {
  // Not `Object.hasOwn`: dnt adds a polyfill of what is newer than the
  // target of the npm build, i.e. code which runs when the package is loaded.
  return opts == null ||
      Object.getOwnPropertyDescriptor(opts, name) === undefined
    ? undefined
    : opts[name];
}

/**
 * The Web Cryptography API of the runtime, if it has one.
 */
export function webCrypto(): SubtleCrypto | undefined {
  // Not `globalThis` by itself, which dnt replaces with a proxy of its own
  // in the package for npm.
  return globalThis.crypto?.subtle;
}

/** Random octets from the runtime. */
export function randomBytes(size: number): Uint8Array {
  const api = globalThis.crypto;
  if (api === undefined) {
    throw new Error("Web Crypto API is not available");
  }
  return api.getRandomValues(new Uint8Array(size));
}

/** The concatenation of two octet strings. */
export function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

/**
 * The hybrid KEM which a function of a traditional component belongs to.
 */
export function paramsOf(
  component: { readonly hybrid: HybridKemParams },
): HybridKemParams {
  // Of the function itself: one of Function.prototype or Object.prototype,
  // which something else has polluted, would make any function one of a
  // hybrid KEM of its choice.
  const p = ownOption(
    component as { hybrid?: HybridKemParams } | undefined,
    "hybrid",
  );
  if (typeof p?.name !== "string") {
    throw new Error(
      "the function of the traditional component must be one of a hybrid KEM",
    );
  }
  return p;
}

/** The components of a hybrid KEM, as a fallback is made of them. */
export interface Components<P, T> {
  /** The hybrid KEM which the traditional component belongs to. */
  readonly p: HybridKemParams;
  /** The options of the function of the post-quantum component, if any. */
  readonly pqOpts: P | undefined;
  /** The options of the function of the traditional component, if any. */
  readonly tOpts: T | undefined;
}

/**
 * Checks the functions of the two components which a fallback is made of,
 * and reads the options for them: those which `opts` has itself.
 */
export function componentsOf<P, T>(
  pq: unknown,
  t: { readonly hybrid: HybridKemParams },
  opts: { pq?: P; t?: T } | undefined,
): Components<P, T> {
  const p = paramsOf(t);
  if (typeof pq !== "function") {
    throw new TypeError(
      "the function of the post-quantum component must be a function",
    );
  }
  if (typeof t !== "function") {
    throw new TypeError(
      "the function of the traditional component must be a function",
    );
  }
  // Each is given to the function of its component as it is: an object of
  // the caller's, which the function reads as it reads its options.
  return { p, pqOpts: ownOption(opts, "pq"), tOpts: ownOption(opts, "t") };
}
