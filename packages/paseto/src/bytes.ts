// This module has nothing but function declarations, so that a bundler drops
// what an application does not use without having to prove that an
// expression at the top level has no side effect.

import { PasetoError } from "./errors.ts";

/**
 * Returns the number of the elements of a Uint8Array, or -1 for anything
 * else.
 *
 * Both are read with the getters of %TypedArray%.prototype rather than from
 * the value. Unlike `instanceof`, they identify a Uint8Array which was
 * created in another realm (an iframe or node:vm), and a subclass cannot
 * override them, so the number is the one of the elements which are really
 * there. Another type such as ArrayBuffer has `byteLength` but no elements to
 * read, so it would be encoded as zeros.
 */
export function sizeOfBytes(value: unknown): number {
  const proto = Object.getPrototypeOf(Uint8Array.prototype);
  const get = (name: string | symbol): unknown =>
    Object.getOwnPropertyDescriptor(proto, name)!.get!.call(value);
  return get(Symbol.toStringTag) === "Uint8Array"
    ? get("length") as number
    : -1;
}

/**
 * Copies an argument which must be a Uint8Array to a plain Uint8Array of its
 * own buffer, which does not change while it is in use. The argument is read
 * only once, here.
 *
 * @param value The argument, which may be anything.
 * @param name Its name, for the message.
 * @throws {PasetoError} if it is not a Uint8Array.
 */
export function bytesOf(value: unknown, name: string): Uint8Array {
  const size = sizeOfBytes(value);
  if (size < 0) {
    throw new PasetoError(`${name} must be a Uint8Array`);
  }
  const copy = new Uint8Array(size);
  // The elements which are really there, whatever the value says of them.
  copy.set(value as Uint8Array);
  return copy;
}

/** The octets of a text which is ASCII: a header, or a label. */
export function asciiOf(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < out.length; i++) {
    out[i] = text.charCodeAt(i);
  }
  return out;
}

/** The concatenation of octet strings, in a new array. */
export function concat(...parts: Uint8Array[]): Uint8Array {
  let size = 0;
  for (const part of parts) {
    size += part.length;
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
