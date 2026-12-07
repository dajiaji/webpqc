import { assertEquals, assertNotEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { equalBytes } from "../src/equal.ts";
import { pae } from "../src/pae.ts";
import {
  bytesToHex,
  randomBytes,
  referencePae,
  sequence,
  utf8,
} from "./utils.ts";

// Pre-Authentication Encoding, and the comparison of what is authenticated.

describe("pae", () => {
  it("should give the examples of the specification", () => {
    // PAE Definition of the specification.
    assertEquals(bytesToHex(pae([])), "0000000000000000");
    assertEquals(
      bytesToHex(pae([new Uint8Array(0)])),
      "01000000000000000000000000000000",
    );
    assertEquals(
      bytesToHex(pae([utf8("test")])),
      "0100000000000000040000000000000074657374",
    );
  });

  it("should write the lengths in little endian", () => {
    assertEquals(
      bytesToHex(pae([sequence(258)]).subarray(0, 16)),
      "01000000000000000201000000000000",
    );
    assertEquals(
      bytesToHex(pae([new Uint8Array(0x01020304)]).subarray(0, 16)),
      "01000000000000000403020100000000",
    );
    // The number of the pieces, too.
    const many = Array.from({ length: 300 }, () => new Uint8Array(0));
    assertEquals(bytesToHex(pae(many).subarray(0, 8)), "2c01000000000000");
  });

  it("should encode as the specification says, for pieces of any size", () => {
    for (let i = 0; i < 50; i++) {
      const pieces = Array.from(
        { length: i % 7 },
        (_, j) => randomBytes((i * 37 + j * 101) % 300),
      );
      assertEquals(pae(pieces), referencePae(pieces));
    }
  });

  it("should not encode two lists of pieces to the same octets", () => {
    // What a concatenation would take for the same.
    const lists = [
      [utf8("ab"), utf8("c")],
      [utf8("a"), utf8("bc")],
      [utf8("abc")],
      [utf8("abc"), utf8("")],
      [utf8(""), utf8("abc")],
      [utf8("a"), utf8("b"), utf8("c")],
    ];
    const encoded = new Set(lists.map((pieces) => bytesToHex(pae(pieces))));
    assertEquals(encoded.size, lists.length);
  });

  it("should not change the pieces", () => {
    const pieces = [sequence(10), sequence(20, 100)];
    const out = pae(pieces);
    assertEquals(pieces, [sequence(10), sequence(20, 100)]);
    out.fill(0);
    assertEquals(pieces[0], sequence(10));
  });
});

describe("equalBytes", () => {
  it("should tell arrays of the same octets", () => {
    assertEquals(equalBytes(new Uint8Array(0), new Uint8Array(0)), true);
    for (const n of [1, 32, 48, 1000]) {
      const a = randomBytes(n);
      assertEquals(equalBytes(a, a), true);
      assertEquals(equalBytes(a, a.slice()), true);
    }
  });

  it("should tell arrays which differ in a bit anywhere", () => {
    const a = randomBytes(48);
    for (let i = 0; i < a.length; i++) {
      for (const bit of [0x01, 0x80]) {
        const b = a.slice();
        b[i] ^= bit;
        assertEquals(equalBytes(a, b), false);
        assertEquals(equalBytes(b, a), false);
      }
    }
  });

  it("should tell arrays of other lengths", () => {
    const a = new Uint8Array(32);
    assertEquals(equalBytes(a, new Uint8Array(31)), false);
    assertEquals(equalBytes(a, new Uint8Array(33)), false);
    assertEquals(equalBytes(a, new Uint8Array(0)), false);
    assertEquals(equalBytes(new Uint8Array(0), a), false);
    assertNotEquals(a, new Uint8Array(31));
  });
});
