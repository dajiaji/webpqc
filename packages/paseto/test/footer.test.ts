import { assertEquals, assertThrows } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { decodeFooter, PasetoError } from "../mod.ts";
import {
  localKey,
  randomBytes,
  referenceEncode,
  secretKey,
  textOf,
  toyMlDsa,
  utf8,
  VERSIONS,
} from "./utils.ts";
import { loadVectors } from "./vectors.ts";

// decodeFooter: the footer of a token which is not authenticated yet.

const VECTORS = (await Promise.all(VERSIONS.map((v) => loadVectors(v.version))))
  .flat();

describe("decodeFooter", () => {
  it("should give the footers of the test vectors", () => {
    const accepted = VECTORS.filter((t) => !t["expect-fail"]);
    assertEquals(accepted.length, 20);
    for (const t of accepted) {
      assertEquals(textOf(decodeFooter(t.token)), t.footer, t.name);
    }
  });

  VERSIONS.forEach((v) =>
    it(`should give the footer of a token of ${v.version}`, async () => {
      const footer = utf8('{"kid":"k6.lid.鍵"}');
      const encryptor = await v.createEncryptor(localKey(v, randomBytes(32)));
      const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
      const signer = await v.createSigner(
        secretKey(v, randomBytes(32)),
        toy.deriveKeyPair,
        toy.createSigner,
      );
      const payload = utf8("hello");
      for (
        const token of [
          await encryptor.encrypt(payload, { footer }),
          await signer.sign(payload, { footer }),
        ]
      ) {
        assertEquals(decodeFooter(token), footer);
      }
      // An empty one for a token which has none.
      for (
        const token of [
          await encryptor.encrypt(payload),
          await signer.sign(payload),
        ]
      ) {
        assertEquals(decodeFooter(token), new Uint8Array(0));
      }
    })
  );

  it("should give the footer of a token of any version and any purpose", () => {
    // Nothing but the parts is looked at: the token is not authenticated.
    const foot = referenceEncode(utf8("key-1"));
    for (
      const token of [
        `v4.public.AAAA.${foot}`,
        `v3.local.AAAA.${foot}`,
        `v7.other.AAAA.${foot}`,
        `a.b.c.${foot}`,
        // A body which is not in base64url.
        `v6.local.****.${foot}`,
      ]
    ) {
      assertEquals(textOf(decodeFooter(token)), "key-1");
    }
    assertEquals(decodeFooter("v6.local.AAAA"), new Uint8Array(0));
  });

  it("should give another copy each time", () => {
    const token = `v6.local.AAAA.${referenceEncode(utf8("key-1"))}`;
    const first = decodeFooter(token);
    first.fill(0);
    assertEquals(textOf(decodeFooter(token)), "key-1");
  });

  it("should reject what does not have the parts of a token", () => {
    const cases: [unknown, string][] = [
      [undefined, "token must be a string"],
      [null, "token must be a string"],
      [1, "token must be a string"],
      [utf8("v6.local.AAAA"), "token must be a string"],
      ["", "token must have three or four parts"],
      ["v6.local", "token must have three or four parts"],
      ["v6.local.AAAA.Zg.Zg", "token must have three or four parts"],
      ["v6.local.AAAA.Zg.", "token must have three or four parts"],
      ["v6.local.AAAA.", "token must have no empty part"],
      ["v6.local..Zg", "token must have no empty part"],
      ["v6.local.", "token must have no empty part"],
      [".local.AAAA", "token must have no empty part"],
      ["v6..AAAA.Zg", "token must have no empty part"],
    ];
    for (const [token, message] of cases) {
      assertThrows(
        () => decodeFooter(token as string),
        PasetoError,
        message,
      );
    }
  });

  it("should reject a footer which is not in base64url without padding", () => {
    for (
      const foot of [
        "Zg==",
        "Zg=",
        "Z",
        "Zh",
        "Zm9v+",
        "Zm9v/",
        "Zm 9v",
        "Zm9v\n",
      ]
    ) {
      assertThrows(
        () => decodeFooter(`v6.local.AAAA.${foot}`),
        PasetoError,
        "the footer must be in base64url without padding",
      );
    }
  });

  it("should reject a token which is longer than maxLength", () => {
    const token = `v6.local.AAAA.${referenceEncode(utf8("key-1"))}`;
    assertThrows(
      () => decodeFooter(token, { maxLength: token.length - 1 }),
      PasetoError,
      `token must be at most ${token.length - 1} characters`,
    );
    for (const maxLength of [token.length, Infinity, undefined]) {
      assertEquals(textOf(decodeFooter(token, { maxLength })), "key-1");
    }
    // 1 MiB by default.
    assertThrows(
      () => decodeFooter(`v6.local.${"A".repeat(1048576)}`),
      PasetoError,
      "token must be at most 1048576 characters",
    );
  });

  it("should reject options which are not valid", () => {
    const token = "v6.local.AAAA.Zg";
    for (const opts of [null, "footer", 1, true]) {
      assertThrows(
        () => decodeFooter(token, opts as unknown as undefined),
        PasetoError,
        "opts must be an object",
      );
    }
    for (const maxLength of [-1, 1.5, NaN, "1000", null] as unknown[]) {
      assertThrows(
        () => decodeFooter(token, { maxLength: maxLength as number }),
        PasetoError,
        "maxLength must be a non-negative integer or Infinity",
      );
    }
    // Not one which the options inherit.
    assertEquals(
      textOf(decodeFooter(token, Object.create({ maxLength: 1 }))),
      "f",
    );
  });
});
