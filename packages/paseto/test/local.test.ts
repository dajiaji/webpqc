import {
  assertEquals,
  assertInstanceOf,
  assertNotEquals,
  assertRejects,
} from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import * as vm from "node:vm";

import { PasetoError } from "../mod.ts";
import { tokenOf } from "../src/token/write.ts";
import { importV5, sealV5 } from "../src/v5/local.ts";
import { sealV6 } from "../src/v6/local.ts";
import {
  hexToBytes,
  localKey,
  notKeys,
  randomBytes,
  referenceDecode,
  referenceEncode,
  sequence,
  textOf,
  utf8,
  VERSIONS,
} from "./utils.ts";
import { loadVectors, type Vector } from "./vectors.ts";

// The tokens of the purpose "local": the test vectors of the specification,
// and what the encryptors and the decryptors accept and reject.

/**
 * Encrypts with a nonce which is given, as only the tests do: the
 * encryptors take a fresh random one for each token.
 */
async function encryptWith(
  version: string,
  key: Uint8Array,
  nonce: Uint8Array,
  payload: Uint8Array,
  footer: Uint8Array,
  implicit: Uint8Array,
): Promise<string> {
  const header = `${version}.local.`;
  const body = version === "v5"
    ? await sealV5(
      await importV5(key),
      utf8(header),
      nonce,
      payload,
      footer,
      implicit,
    )
    : sealV6(key, utf8(header), nonce, payload, footer, implicit);
  return tokenOf(header, body, footer);
}

/** What is not a Uint8Array, for an option which has to be one. */
const NOT_BYTES: unknown[] = [null, "footer", new ArrayBuffer(4), [1, 2]];

const VECTORS = new Map<string, Vector[]>();
for (const { version } of VERSIONS) {
  VECTORS.set(
    version,
    (await loadVectors(version)).filter((v) => v.key !== undefined),
  );
}

VERSIONS.forEach((v) =>
  describe(`${v.version}.local`, () => {
    const header = `${v.version}.local.`;
    const vectors = VECTORS.get(v.version)!;
    const accepted = vectors.filter((t) => !t["expect-fail"]);
    const rejected = vectors.filter((t) => t["expect-fail"]);

    describe("test vectors", () => {
      it("should have the tests of the purpose", () => {
        assertEquals(accepted.length, 5);
        assertEquals(rejected.length, 10);
      });

      accepted.forEach((t) =>
        describe(t.name, () => {
          const key = hexToBytes(t.key!);
          const implicitAssertion = utf8(t["implicit-assertion"]);
          const footer = utf8(t.footer);

          it("should decrypt the token", async () => {
            const decryptor = await v.createDecryptor(localKey(v, key));
            const res = await decryptor.decrypt(t.token, { implicitAssertion });
            assertEquals(res.payload, utf8(t.payload!));
            assertEquals(res.footer, footer);
          });

          it("should decrypt the token of the footer which is expected", async () => {
            const decryptor = await v.createDecryptor(localKey(v, key));
            const res = await decryptor.decrypt(t.token, {
              implicitAssertion,
              footer,
            });
            assertEquals(textOf(res.payload), t.payload);
          });

          it("should give the token for the nonce", async () => {
            assertEquals(
              await encryptWith(
                v.version,
                key,
                hexToBytes(t.nonce!),
                utf8(t.payload!),
                footer,
                implicitAssertion,
              ),
              t.token,
            );
          });
        })
      );

      rejected.forEach((t) =>
        it(`should reject ${t.name}: ${t.comment}`, async () => {
          const decryptor = await v.createDecryptor(
            localKey(v, hexToBytes(t.key!)),
          );
          await assertRejects(
            () =>
              decryptor.decrypt(t.token, {
                implicitAssertion: utf8(t["implicit-assertion"]),
              }),
            PasetoError,
          );
        })
      );
    });

    describe("encrypt and decrypt", () => {
      for (const size of [0, 1, 31, 32, 63, 64, 65, 128, 1000, 70000]) {
        it(`should round-trip a payload of ${size} octets`, async () => {
          const key = randomBytes(32);
          const payload = randomBytes(size);
          const encryptor = await v.createEncryptor(localKey(v, key));
          const decryptor = await v.createDecryptor(localKey(v, key));
          const token = await encryptor.encrypt(payload);

          // The header, and the nonce, the ciphertext and the tag.
          assertEquals(token.startsWith(header), true);
          assertEquals(token.split(".").length, 3);
          assertEquals(
            referenceDecode(token.slice(header.length)).length,
            32 + size + v.tagSize,
          );
          const res = await decryptor.decrypt(token);
          assertEquals(res.payload, payload);
          assertEquals(res.footer, new Uint8Array(0));
        });
      }

      it("should round-trip a footer and an implicit assertion", async () => {
        const key = randomBytes(32);
        const payload = utf8("PASETO ☃\u0000message");
        const footer = utf8('{"kid":"鍵"}');
        const implicitAssertion = randomBytes(40);
        const encryptor = await v.createEncryptor(localKey(v, key));
        const decryptor = await v.createDecryptor(localKey(v, key));
        const token = await encryptor.encrypt(payload, {
          footer,
          implicitAssertion,
        });

        // The footer is in the token as it is, and the assertion is not.
        const parts = token.split(".");
        assertEquals(parts.length, 4);
        assertEquals(parts[3], referenceEncode(footer));
        const res = await decryptor.decrypt(token, { implicitAssertion });
        assertEquals(res.payload, payload);
        assertEquals(res.footer, footer);
        assertEquals(
          (await decryptor.decrypt(token, { implicitAssertion, footer }))
            .payload,
          payload,
        );
      });

      it("should give another token each time", async () => {
        const encryptor = await v.createEncryptor(localKey(v, randomBytes(32)));
        const payload = utf8("hello");
        const tokens = new Set<string>();
        const nonces = new Set<string>();
        for (let i = 0; i < 20; i++) {
          const token = await encryptor.encrypt(payload);
          tokens.add(token);
          nonces.add(token.slice(header.length, header.length + 43));
        }
        assertEquals(tokens.size, 20);
        assertEquals(nonces.size, 20);
      });

      it("should give a token with no footer for an empty one", async () => {
        const key = randomBytes(32);
        const encryptor = await v.createEncryptor(localKey(v, key));
        const decryptor = await v.createDecryptor(localKey(v, key));
        const token = await encryptor.encrypt(utf8("hello"), {
          footer: new Uint8Array(0),
        });
        assertEquals(token.split(".").length, 3);
        // No footer is the empty one which is expected.
        const res = await decryptor.decrypt(token, {
          footer: new Uint8Array(0),
        });
        assertEquals(res.footer, new Uint8Array(0));
      });

      it("should read the arguments when it is called", async () => {
        const key = localKey(v, randomBytes(32));
        const encryptor = await v.createEncryptor(key);
        const decryptor = await v.createDecryptor(key);
        const payload = utf8("hello");
        const footer = utf8("footer");
        const implicitAssertion = utf8("assertion");
        const pending = encryptor.encrypt(payload, {
          footer,
          implicitAssertion,
        });
        // What is changed after the call is not what is encrypted.
        payload.fill(0);
        footer.fill(0);
        implicitAssertion.fill(0);
        const token = await pending;
        const res = await decryptor.decrypt(token, {
          implicitAssertion: utf8("assertion"),
        });
        assertEquals(textOf(res.payload), "hello");
        assertEquals(textOf(res.footer), "footer");
      });

      it("should take the octets of another realm", async () => {
        const foreign = (bytes: Uint8Array): Uint8Array =>
          vm.runInNewContext(`new Uint8Array([${bytes.join(",")}])`);
        const key = localKey(v, randomBytes(32));
        const encryptor = await v.createEncryptor(key);
        const decryptor = await v.createDecryptor(key);
        const token = await encryptor.encrypt(foreign(utf8("hello")), {
          footer: foreign(utf8("footer")),
          implicitAssertion: foreign(utf8("assertion")),
        });
        const res = await decryptor.decrypt(token, {
          footer: foreign(utf8("footer")),
          implicitAssertion: foreign(utf8("assertion")),
        });
        assertEquals(textOf(res.payload), "hello");
        // What is given back is of this realm.
        assertInstanceOf(res.payload, Uint8Array);
        assertInstanceOf(res.footer, Uint8Array);
      });
    });

    describe("an encryptor and a decryptor", () => {
      it("should tell the version and the purpose", async () => {
        const encryptor = await v.createEncryptor(localKey(v, randomBytes(32)));
        const decryptor = await v.createDecryptor(localKey(v, randomBytes(32)));
        assertEquals(encryptor.version, v.version);
        assertEquals(encryptor.purpose, "local");
        assertEquals(decryptor.version, v.version);
        assertEquals(decryptor.purpose, "local");
      });

      it("should give access to nothing but what they are", async () => {
        const encryptor = await v.createEncryptor(localKey(v, randomBytes(32)));
        const decryptor = await v.createDecryptor(localKey(v, randomBytes(32)));
        assertEquals(Reflect.ownKeys(encryptor).sort(), [
          "destroy",
          "encrypt",
          "purpose",
          "version",
        ]);
        assertEquals(Reflect.ownKeys(decryptor).sort(), [
          "decrypt",
          "destroy",
          "purpose",
          "version",
        ]);
        assertEquals(Object.isFrozen(encryptor), true);
        assertEquals(Object.isFrozen(decryptor), true);
      });

      it("should reject after destroy()", async () => {
        const key = randomBytes(32);
        const encryptor = await v.createEncryptor(localKey(v, key));
        const decryptor = await v.createDecryptor(localKey(v, key));
        const token = await encryptor.encrypt(utf8("hello"));
        encryptor.destroy();
        decryptor.destroy();
        await assertRejects(
          () => encryptor.encrypt(utf8("hello")),
          PasetoError,
          "the encryptor is destroyed",
        );
        await assertRejects(
          () => decryptor.decrypt(token),
          PasetoError,
          "the decryptor is destroyed",
        );
        // Not an error the second time.
        encryptor.destroy();
        decryptor.destroy();
      });

      // A key is a PASERK of the type "local" of the version: the octets
      // together with what they are for (Algorithm Lucidity of the
      // specification).
      const notKey = `key must be a PASERK which is "k${
        v.version.slice(1)
      }.local." and 32 octets in base64url`;

      it("should take the key which the package makes of the octets", async () => {
        const octets = randomBytes(32);
        const key = v.encodeLocalKey(octets);
        assertEquals(key, localKey(v, octets));
        const encryptor = await v.createEncryptor(key);
        const decryptor = await v.createDecryptor(key);
        const res = await decryptor.decrypt(
          await encryptor.encrypt(utf8("hello")),
        );
        assertEquals(textOf(res.payload), "hello");
      });

      for (const size of [0, 16, 31, 33, 64]) {
        it(`should reject a key of ${size} octets`, async () => {
          const key = localKey(v, new Uint8Array(size));
          await assertRejects(
            () => v.createEncryptor(key),
            PasetoError,
            notKey,
          );
          await assertRejects(
            () => v.createDecryptor(key),
            PasetoError,
            notKey,
          );
        });
      }

      for (
        const [what, key] of notKeys(v.version, "local", sequence(32, 0xe0))
      ) {
        it(`should reject, for a key, ${what}`, async () => {
          await assertRejects(
            () => v.createEncryptor(key as string),
            PasetoError,
            notKey,
          );
          await assertRejects(
            () => v.createDecryptor(key as string),
            PasetoError,
            notKey,
          );
        });
      }

      it("should not tell the key which it rejects", async () => {
        const key = `${localKey(v, randomBytes(32))}=`;
        const error = await assertRejects(
          () => v.createEncryptor(key),
          PasetoError,
        );
        assertEquals(error.message, notKey);
      });
    });

    describe("encrypt", () => {
      it("should reject a payload which is not a Uint8Array", async () => {
        const encryptor = await v.createEncryptor(localKey(v, randomBytes(32)));
        const payloads: unknown[] = [
          undefined,
          null,
          "hello",
          new ArrayBuffer(8),
          new Uint16Array(8),
          [1, 2, 3],
          { sub: "alice" },
        ];
        for (const payload of payloads) {
          await assertRejects(
            () => encryptor.encrypt(payload as Uint8Array),
            PasetoError,
            "payload must be a Uint8Array",
          );
        }
      });

      it("should reject options which are not valid", async () => {
        const encryptor = await v.createEncryptor(localKey(v, randomBytes(32)));
        const payload = utf8("hello");
        for (const opts of [null, "footer", 1, true]) {
          await assertRejects(
            () => encryptor.encrypt(payload, opts as unknown as undefined),
            PasetoError,
            "opts must be an object",
          );
        }
        for (const value of NOT_BYTES) {
          await assertRejects(
            () => encryptor.encrypt(payload, { footer: value as Uint8Array }),
            PasetoError,
            "footer must be a Uint8Array",
          );
          await assertRejects(
            () =>
              encryptor.encrypt(payload, {
                implicitAssertion: value as Uint8Array,
              }),
            PasetoError,
            "implicitAssertion must be a Uint8Array",
          );
        }
      });

      it("should not take an option which the options inherit", async () => {
        const key = randomBytes(32);
        const encryptor = await v.createEncryptor(localKey(v, key));
        const decryptor = await v.createDecryptor(localKey(v, key));
        const inherited = Object.create({
          footer: utf8("footer"),
          implicitAssertion: utf8("assertion"),
        });
        const token = await encryptor.encrypt(utf8("hello"), inherited);
        assertEquals(token.split(".").length, 3);
        assertEquals(textOf((await decryptor.decrypt(token)).payload), "hello");
      });
    });

    describe("decrypt", () => {
      const key = sequence(32, 0x70);
      const payload = utf8('{"data":"this is a secret message"}');
      const footer = utf8('{"kid":"test-key"}');
      const implicitAssertion = utf8("tenant:test");

      /** A token, and what decrypts it. */
      async function setup(withFooter = true) {
        const encryptor = await v.createEncryptor(localKey(v, key));
        const decryptor = await v.createDecryptor(localKey(v, key));
        const token = await encryptor.encrypt(payload, {
          footer: withFooter ? footer : undefined,
          implicitAssertion,
        });
        return { decryptor, token };
      }

      it("should reject a token which is changed anywhere", async () => {
        const { decryptor, token } = await setup();
        const [, , body, foot] = token.split(".");
        const decoded = referenceDecode(body);
        // An octet of the nonce, of the ciphertext and of the tag, and the
        // first and the last ones.
        const positions = [
          0,
          31,
          32,
          32 + payload.length - 1,
          32 + payload.length,
          decoded.length - 1,
        ];
        for (const i of positions) {
          for (const bit of [0x01, 0x80]) {
            const changed = decoded.slice();
            changed[i] ^= bit;
            await assertRejects(
              () =>
                decryptor.decrypt(
                  `${header}${referenceEncode(changed)}.${foot}`,
                  { implicitAssertion },
                ),
              PasetoError,
              "the token is not authentic",
            );
          }
        }
        // The token as it is.
        assertEquals(
          (await decryptor.decrypt(token, { implicitAssertion })).payload,
          payload,
        );
      });

      it("should reject a token of another footer", async () => {
        const { decryptor, token } = await setup();
        const [, , body] = token.split(".");
        const others = [
          `${header}${body}`,
          `${header}${body}.${referenceEncode(utf8('{"kid":"test-kez"}'))}`,
          `${header}${body}.${referenceEncode(utf8('{"kid":"test-key"} '))}`,
        ];
        for (const other of others) {
          await assertRejects(
            () => decryptor.decrypt(other, { implicitAssertion }),
            PasetoError,
            "the token is not authentic",
          );
        }
      });

      it("should reject a token of another implicit assertion", async () => {
        const { decryptor, token } = await setup();
        const others = [
          undefined,
          new Uint8Array(0),
          utf8("tenant:tesu"),
          utf8("tenant:test "),
        ];
        for (const other of others) {
          await assertRejects(
            () => decryptor.decrypt(token, { implicitAssertion: other }),
            PasetoError,
            "the token is not authentic",
          );
        }
      });

      it("should reject a token of another key", async () => {
        const { token } = await setup();
        const other = key.slice();
        other[31] ^= 1;
        const decryptor = await v.createDecryptor(localKey(v, other));
        await assertRejects(
          () => decryptor.decrypt(token, { implicitAssertion }),
          PasetoError,
          "the token is not authentic",
        );
      });

      it("should reject a token whose footer is not the one which is expected", async () => {
        const { decryptor, token } = await setup();
        const others = [
          new Uint8Array(0),
          utf8('{"kid":"test-kez"}'),
          utf8('{"kid":"test-key"} '),
          utf8('{"kid":"test-ke'),
        ];
        for (const other of others) {
          await assertRejects(
            () =>
              decryptor.decrypt(token, { implicitAssertion, footer: other }),
            PasetoError,
            "the footer is not the one which is expected",
          );
        }
        // A token which has no footer, for one which is expected.
        const none = await setup(false);
        await assertRejects(
          () =>
            none.decryptor.decrypt(none.token, { implicitAssertion, footer }),
          PasetoError,
          "the footer is not the one which is expected",
        );
      });

      it("should reject a token of another version or purpose", async () => {
        const { decryptor, token } = await setup();
        const rest = token.slice(header.length);
        const other = v.version === "v5" ? "v6" : "v5";
        const headers = [
          `${other}.local.`,
          `${v.version}.public.`,
          "v4.local.",
          "v3.local.",
          `${v.version.toUpperCase()}.local.`,
          `${v.version}.LOCAL.`,
          `${v.version}c.local.`,
          ` ${v.version}.local.`,
        ];
        for (const h of headers) {
          await assertRejects(
            () => decryptor.decrypt(`${h}${rest}`, { implicitAssertion }),
            PasetoError,
            `token must begin with "${header}"`,
          );
        }
      });

      it("should reject what does not have the parts of a token", async () => {
        const { decryptor, token } = await setup();
        const [, , body, foot] = token.split(".");
        const cases: [string, string][] = [
          ["", "token must have three or four parts"],
          [header.slice(0, -1), "token must have three or four parts"],
          [body, "token must have three or four parts"],
          [`${body}.${foot}`, "token must have three or four parts"],
          [`${token}.${foot}`, "token must have three or four parts"],
          [`${token}.`, "token must have three or four parts"],
          [`${token}.a.b.c`, "token must have three or four parts"],
          [header, "token must have no empty part"],
          [`${header}.${foot}`, "token must have no empty part"],
          [`${header}${body}.`, "token must have no empty part"],
          [`.${header.slice(3)}${body}`, "token must have no empty part"],
        ];
        for (const [value, message] of cases) {
          await assertRejects(
            () => decryptor.decrypt(value, { implicitAssertion }),
            PasetoError,
            message,
          );
        }
      });

      it("should reject a token which is not in base64url", async () => {
        const { decryptor, token } = await setup();
        const [, , body, foot] = token.split(".");
        const values = [
          `${header}${body}=.${foot}`,
          `${header}${body}.${foot}=`,
          `${header}+${body.slice(1)}.${foot}`,
          `${header}/${body.slice(1)}.${foot}`,
          `${header} ${body.slice(1)}.${foot}`,
          `${header}${body}.${foot.slice(0, -1)}*`,
          `${header}${body}\n.${foot}`,
          // A length which no octets are encoded to: one character more
          // than a multiple of four.
          `${header}${body}${
            "A".repeat((5 - body.length % 4) % 4 || 4)
          }.${foot}`,
        ];
        for (const value of values) {
          await assertRejects(
            () => decryptor.decrypt(value, { implicitAssertion }),
            PasetoError,
            "token must be in base64url without padding",
          );
        }
      });

      it("should reject a token whose last character has other bits", async () => {
        // A footer of one octet is two characters, of which the last has
        // four bits which are not of the octet.
        const encryptor = await v.createEncryptor(localKey(v, key));
        const decryptor = await v.createDecryptor(localKey(v, key));
        const token = await encryptor.encrypt(payload, { footer: utf8("f") });
        assertEquals(token.endsWith(".Zg"), true);
        assertEquals(textOf((await decryptor.decrypt(token)).footer), "f");
        // "w" is not one of them: its four bits are zero, so it is the
        // footer "g", which is another footer.
        for (const last of ["h", "i", "o", "x", "_"]) {
          await assertRejects(
            () => decryptor.decrypt(`${token.slice(0, -1)}${last}`),
            PasetoError,
            "token must be in base64url without padding",
          );
        }
        await assertRejects(
          () => decryptor.decrypt(`${token.slice(0, -1)}w`),
          PasetoError,
          "the token is not authentic",
        );
      });

      it("should reject a token which is too short", async () => {
        const decryptor = await v.createDecryptor(localKey(v, key));
        const least = 32 + v.tagSize;
        for (const size of [1, 32, least - 1]) {
          await assertRejects(
            () => decryptor.decrypt(
              `${header}${referenceEncode(new Uint8Array(size))}`,
            ),
            PasetoError,
            "token is too short",
          );
        }
        // Of the least size, it is one which is not authentic.
        await assertRejects(
          () => decryptor.decrypt(
            `${header}${referenceEncode(new Uint8Array(least))}`,
          ),
          PasetoError,
          "the token is not authentic",
        );
      });

      it("should reject a token which is not a string", async () => {
        const decryptor = await v.createDecryptor(localKey(v, key));
        const tokens: unknown[] = [
          undefined,
          null,
          1,
          utf8("v5.local.AAAA"),
          ["v5", "local", "AAAA"],
          { toString: () => "v5.local.AAAA" },
        ];
        for (const token of tokens) {
          await assertRejects(
            () => decryptor.decrypt(token as string),
            PasetoError,
            "token must be a string",
          );
        }
      });

      it("should reject a token which is longer than maxLength", async () => {
        const { decryptor, token } = await setup();
        await assertRejects(
          () =>
            decryptor.decrypt(token, {
              implicitAssertion,
              maxLength: token.length - 1,
            }),
          PasetoError,
          `token must be at most ${token.length - 1} characters`,
        );
        for (const maxLength of [token.length, Infinity, undefined]) {
          const res = await decryptor.decrypt(token, {
            implicitAssertion,
            maxLength,
          });
          assertEquals(res.payload, payload);
        }
        // 1 MiB by default.
        await assertRejects(
          () => decryptor.decrypt(`${header}${"A".repeat(1048576)}`),
          PasetoError,
          "token must be at most 1048576 characters",
        );
      });

      it("should reject options which are not valid", async () => {
        const { decryptor, token } = await setup();
        for (const opts of [null, "footer", 1, true]) {
          await assertRejects(
            () => decryptor.decrypt(token, opts as unknown as undefined),
            PasetoError,
            "opts must be an object",
          );
        }
        for (const maxLength of [-1, 1.5, NaN, -Infinity, "1000", null, 10n]) {
          await assertRejects(
            () =>
              decryptor.decrypt(token, {
                implicitAssertion,
                maxLength: maxLength as number,
              }),
            PasetoError,
            "maxLength must be a non-negative integer or Infinity",
          );
        }
        for (const value of NOT_BYTES) {
          await assertRejects(
            () => decryptor.decrypt(token, { footer: value as Uint8Array }),
            PasetoError,
            "footer must be a Uint8Array",
          );
          await assertRejects(
            () => decryptor.decrypt(token, {
              implicitAssertion: value as Uint8Array,
            }),
            PasetoError,
            "implicitAssertion must be a Uint8Array",
          );
        }
      });

      it("should not take an option which the options inherit", async () => {
        const { decryptor, token } = await setup();
        // Neither a limit which is lifted, nor a footer which is expected.
        const inherited = Object.create({
          maxLength: 1,
          footer: utf8("another"),
        });
        inherited.implicitAssertion = implicitAssertion;
        assertEquals(
          (await decryptor.decrypt(token, inherited)).payload,
          payload,
        );
      });

      it("should give another copy of the payload each time", async () => {
        const { decryptor, token } = await setup();
        const first = await decryptor.decrypt(token, { implicitAssertion });
        first.payload.fill(0);
        first.footer.fill(0);
        const second = await decryptor.decrypt(token, { implicitAssertion });
        assertEquals(second.payload, payload);
        assertEquals(second.footer, footer);
        assertNotEquals(first.payload, second.payload);
      });
    });
  })
);

describe("the purpose local", () => {
  it("should not decrypt a token of the other version with the same key", async () => {
    const key = randomBytes(32);
    for (
      const [a, b] of [[VERSIONS[0], VERSIONS[1]], [VERSIONS[1], VERSIONS[0]]]
    ) {
      const token = await (await a.createEncryptor(localKey(a, key))).encrypt(
        utf8("hello"),
      );
      const decryptor = await b.createDecryptor(localKey(b, key));
      await assertRejects(() => decryptor.decrypt(token), PasetoError);
      // Nor with the header of the other version.
      const swapped = `${b.version}.local.${token.split(".")[2]}`;
      await assertRejects(() => decryptor.decrypt(swapped), PasetoError);
    }
  });
});

describe("AES-256-CTR of the runtime", () => {
  // The counter of "v5.local" is the whole block, a big-endian integer of
  // 128 bits (AES-256-CTR Counter Encoding of the specification): the block
  // after ff..ff is 00..00, and the one after 00..00ff is 00..0100.
  const cases: [string, string][] = [
    ["000000000000000000000000000000ff", "00000000000000000000000000000100"],
    ["000000000000000000000000ffffffff", "00000000000000000000000100000000"],
    ["ffffffffffffffffffffffffffffffff", "00000000000000000000000000000000"],
  ];

  cases.forEach(([initial, next]) =>
    it(`should count from ${initial} to ${next}`, async () => {
      const key = await crypto.subtle.importKey(
        "raw",
        sequence(32, 0x10) as Uint8Array<ArrayBuffer>,
        "AES-CTR",
        false,
        ["encrypt"],
      );
      const stream = async (counter: string, blocks: number) =>
        new Uint8Array(
          await crypto.subtle.encrypt(
            {
              name: "AES-CTR",
              counter: hexToBytes(counter) as Uint8Array<ArrayBuffer>,
              length: 128,
            },
            key,
            new Uint8Array(16 * blocks),
          ),
        );
      const two = await stream(initial, 2);
      assertEquals(two.subarray(16), await stream(next, 1));
      assertNotEquals(two.subarray(0, 16), two.subarray(16));
    })
  );
});
