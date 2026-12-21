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
 * %TypedArray%.prototype.keys, used only for the validation which it does
 * before anything else: it throws a TypeError for a typed array which has lost
 * its elements. It neither reads nor writes the elements.
 */
const typedArrayKeys =
  /* @__PURE__ */ (() =>
    Object.getPrototypeOf(Uint8Array.prototype).keys as (
      this: unknown,
    ) => unknown)();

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
 * `byteLength` a subclass of it reports. The length of a key, a seed or a
 * signature is validated with it, as the elements are what is copied and
 * read afterwards.
 */
export function byteLengthOf(value: Uint8Array): number {
  return typedArrayByteLength.call(value);
}

/**
 * Copies a Uint8Array to a plain Uint8Array of its own buffer, which has the
 * elements which were there when it was called, whatever is done with the
 * original afterwards.
 *
 * What is read more than once, or with a method of the value, is read from
 * a copy. Its length is the number of the elements which were copied,
 * whatever `byteLength` a subclass of Uint8Array reports, its methods are
 * the built-in ones, whatever a subclass overrides, and its content does
 * not change while it is in use, even if the original is on a
 * SharedArrayBuffer which another thread writes to.
 */
export function copyBytes(value: Uint8Array): Uint8Array {
  return new Uint8Array(value);
}

/**
 * Asserts that an argument is a Uint8Array which still has its elements.
 *
 * Another type such as ArrayBuffer has `byteLength` but no elements to read,
 * so it would be hashed as empty. The same holds for a Uint8Array whose buffer
 * was detached, e.g. transferred to a worker, or resized so that the view is
 * out of bounds: its length is 0, so a message or a context string would be
 * signed or verified as an empty one. A genuine empty Uint8Array is valid.
 */
export function assertBytes(value: unknown, name: string): void {
  if (typedArrayName.call(value) !== "Uint8Array") {
    throw new Error(`${name} must be a Uint8Array`);
  }
  if (typedArrayByteLength.call(value) === 0) {
    try {
      typedArrayKeys.call(value);
    } catch {
      throw new Error(`${name} must not be detached or out of bounds`);
    }
  }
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

const MAX_CONTEXT_SIZE = 255;
/** Validate and snapshot the context before delegation. */
export function checkContext(ctx?: Uint8Array): Uint8Array {
  if (ctx === undefined) {
    return new Uint8Array(0);
  }
  assertBytes(ctx, "context");
  if (byteLengthOf(ctx) > MAX_CONTEXT_SIZE) {
    throw new Error("context must be at most 255 bytes in length");
  }
  // A copy as a plain Uint8Array, so that the length which is encoded
  // before the context is the number of the octets which are hashed,
  // whatever `length` or `byteLength` a subclass of Uint8Array reports.
  const copy = new Uint8Array(ctx);
  if (copy.byteLength > MAX_CONTEXT_SIZE) {
    throw new Error("context must be at most 255 bytes in length");
  }
  return copy;
}
