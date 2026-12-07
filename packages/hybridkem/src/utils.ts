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
  const p = (component as { hybrid?: HybridKemParams } | undefined)?.hybrid;
  if (typeof p?.name !== "string") {
    throw new Error(
      "the function of the traditional component must be one of a hybrid KEM",
    );
  }
  return p;
}
