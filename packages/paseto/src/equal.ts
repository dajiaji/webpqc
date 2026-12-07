// This module has nothing but function declarations, as ./bytes.ts.

/**
 * Whether two arrays of octets are the same, in a time which does not depend
 * on where they differ: an authentication tag, or a footer which is
 * expected, is compared so (the specification requires a constant-time
 * comparison). Their lengths are not secret.
 */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}
