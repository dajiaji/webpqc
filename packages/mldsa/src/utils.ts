/**
 * The getter of %TypedArray%.prototype[Symbol.toStringTag], which returns the
 * built-in type name of a typed array and undefined for anything else. Unlike
 * `instanceof` or `constructor.name`, it also identifies a Uint8Array, or an
 * instance of its subclass, which was created in another realm (an iframe or
 * node:vm), and it cannot be overridden by the value.
 */
const typedArrayName = /* @__PURE__ */ (() =>
  Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(Uint8Array.prototype),
    Symbol.toStringTag,
  )!.get as (this: unknown) => string | undefined)();

/**
 * The getter of %TypedArray%.prototype.byteLength. Unlike the property of the
 * value, it cannot be overridden by a subclass of Uint8Array, so it gives the
 * number of the elements which are really there.
 */
const typedArrayByteLength =
  /* @__PURE__ */ (() =>
    Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      "byteLength",
    )!.get as (this: unknown) => number)();

/**
 * The number of the elements which a Uint8Array really has, whatever
 * `byteLength` a subclass of it reports. A length is validated with it, as
 * the elements are what is copied and read afterwards.
 */
export function byteLengthOf(value: Uint8Array): number {
  return typedArrayByteLength.call(value);
}

/**
 * Asserts that an argument is a Uint8Array. Another type such as ArrayBuffer
 * has `byteLength` but no elements to read, so it would be hashed as empty.
 *
 * So would a Uint8Array whose buffer is detached, e.g. transferred to a
 * worker, or which is out of the bounds of a buffer which was resized: it
 * has no elements to read any more, and is not the empty input which it
 * looks like. It reports the length of an empty one, and copying is what
 * tells them apart: it throws for the former.
 */
export function assertBytes(value: unknown, name: string): void {
  if (typedArrayName.call(value) !== "Uint8Array") {
    throw new Error(`${name} must be a Uint8Array`);
  }
  if (typedArrayByteLength.call(value) === 0) {
    try {
      copyBytes(value as Uint8Array);
    } catch {
      throw new Error(`${name} is detached or out of bounds`);
    }
  }
}

/**
 * Copies a Uint8Array to a plain Uint8Array of its own buffer.
 *
 * A key or a seed is copied before anything is derived from it, and only the
 * copy is used afterwards. Its length is the number of the elements which
 * were copied, whatever `byteLength` a subclass of Uint8Array reports, and
 * its content does not change while it is in use, even if the original is on
 * a SharedArrayBuffer which another thread writes to.
 */
export function copyBytes(value: Uint8Array): Uint8Array {
  return new Uint8Array(value);
}

/**
 * Reads an option which the object has itself, and not one which it
 * inherits.
 *
 * The options of a call are the object's own properties alone. One of its
 * prototype, e.g. of `Object.prototype` which something else has polluted,
 * would otherwise be taken for an option which the caller gave: a `seed` of
 * a signature which was given none, which whoever put it there knows, or a
 * `context` which the caller did not give, under which a signature would be
 * made or accepted.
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

/** The Web Cryptography API of the runtime, which gives the random values. */
export function getCrypto(): Crypto {
  if (globalThis.crypto === undefined) {
    throw new Error("Web Crypto API is not available");
  }
  return globalThis.crypto;
}
