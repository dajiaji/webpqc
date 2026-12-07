// This module has nothing but function declarations, as ./bytes.ts.

/**
 * Writes a length as a 64-bit unsigned integer in little endian (LE64 of the
 * specification). The most significant bit is always clear, as a length is
 * less than 2^53.
 */
function writeLength(out: Uint8Array, offset: number, length: number): void {
  let lo = length % 0x100000000;
  let hi = (length - lo) / 0x100000000;
  for (let i = 0; i < 4; i++) {
    out[offset + i] = lo & 0xff;
    out[offset + 4 + i] = hi & 0xff;
    lo >>>= 8;
    hi >>>= 8;
  }
}

/**
 * Pre-Authentication Encoding (PAE of the specification, Authentication
 * Padding): the number of the pieces, and each piece after its length, so
 * that no two lists of pieces are encoded to the same octets.
 *
 * @param pieces The pieces, in their order.
 * @returns The encoding, which the caller erases if a piece is secret.
 */
export function pae(pieces: Uint8Array[]): Uint8Array {
  let size = 8;
  for (const piece of pieces) {
    size += 8 + piece.length;
  }
  const out = new Uint8Array(size);
  writeLength(out, 0, pieces.length);
  let offset = 8;
  for (const piece of pieces) {
    writeLength(out, offset, piece.length);
    out.set(piece, offset + 8);
    offset += 8 + piece.length;
  }
  return out;
}
