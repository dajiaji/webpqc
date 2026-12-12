import { assertEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  decryptClaims,
  encryptClaims,
  type PasetoClaims,
  type PasetoClaimsDecryptOptions,
  type PasetoClaimsEncryptOptions,
  PasetoError,
  signClaims,
  verifyClaims,
} from "../mod.ts";
import {
  hexToBytes,
  localKey,
  publicKey,
  randomBytes,
  referenceDecode,
  secretKey,
  textOf,
  toyMlDsa,
  utf8,
  VERSIONS,
  withLlrtJsonParse,
} from "./utils.ts";
import { loadVectors } from "./vectors.ts";

// The claims of a token: what encryptClaims and signClaims write, and what
// decryptClaims and verifyClaims accept and reject. The two purposes share
// what writes and what reads the claims, so each is tested for both.

/** A moment, for the tests which do not depend on the clock. */
const NOW = "2039-01-01T00:00:00Z";

/** Makes a token of claims, and reads the claims of one, for a purpose. */
interface Purpose {
  name: string;
  /** Makes a token of the claims. */
  write(
    claims: PasetoClaims,
    opts?: PasetoClaimsEncryptOptions,
  ): Promise<string>;
  /** Makes a token of a payload which may be anything. */
  writeRaw(payload: Uint8Array): Promise<string>;
  /** Reads the claims of a token. */
  read(
    token: string,
    opts?: PasetoClaimsDecryptOptions,
  ): Promise<{ claims: PasetoClaims; footer: Uint8Array }>;
  /** The payload of a token. */
  payloadOf(token: string): Promise<Uint8Array>;
}

/** The purposes of the versions, each with a fresh key. */
async function purposes(): Promise<Purpose[]> {
  const all: Purpose[] = [];
  for (const v of VERSIONS) {
    const key = randomBytes(32);
    const encryptor = await v.createEncryptor(localKey(v, key));
    const decryptor = await v.createDecryptor(localKey(v, key));
    all.push({
      name: `${v.version}.local`,
      write: (claims, opts) => encryptClaims(encryptor, claims, opts),
      writeRaw: (payload) => encryptor.encrypt(payload),
      read: (token, opts) => decryptClaims(decryptor, token, opts),
      payloadOf: async (token) => (await decryptor.decrypt(token)).payload,
    });
    const toy = toyMlDsa(v.alg, v.pkSize, v.sigSize);
    const seed = randomBytes(32);
    const signer = await v.createSigner(
      secretKey(v, seed),
      toy.deriveKeyPair,
      toy.createSigner,
    );
    const verifier = await v.createVerifier(
      publicKey(v, toy.publicKeyOf(seed)),
      toy.createVerifier,
    );
    all.push({
      name: `${v.version}.public`,
      write: (claims, opts) => signClaims(signer, claims, opts),
      writeRaw: (payload) => signer.sign(payload),
      read: (token, opts) => verifyClaims(verifier, token, opts),
      payloadOf: async (token) => (await verifier.verify(token)).payload,
    });
  }
  return all;
}

const PURPOSES = await purposes();

describe("the test vectors whose payloads are claims", () => {
  // "exp" of the claims of the tests E-2 is 2030-01-01T00:00:00+00:00.
  VERSIONS.forEach((v) =>
    it(`should be accepted until they expire: ${v.version}.local`, async () => {
      const name = `${v.version.slice(1)}-E-2`;
      const t = (await loadVectors(v.version)).find((t) => t.name === name)!;
      const decryptor = await v.createDecryptor(
        localKey(v, hexToBytes(t.key!)),
      );
      for (const now of ["2029-12-31T23:59:59Z", "2030-01-01T00:00:00Z"]) {
        const { claims, footer } = await decryptClaims(decryptor, t.token, {
          now,
        });
        assertEquals(claims, JSON.parse(t.payload!));
        assertEquals(claims.exp, "2030-01-01T00:00:00+00:00");
        assertEquals(footer, new Uint8Array(0));
      }
      await assertRejects(
        () =>
          decryptClaims(decryptor, t.token, { now: "2030-01-01T00:00:01Z" }),
        PasetoError,
        'the token has expired ("exp")',
      );
      // The tests whose claims have no "exp": "{}" (E-1), and one with a
      // footer and an implicit assertion (E-5).
      for (
        const other of [
          `${v.version.slice(1)}-E-1`,
          `${v.version.slice(1)}-E-5`,
        ]
      ) {
        const u = (await loadVectors(v.version)).find((t) => t.name === other)!;
        const implicitAssertion = utf8(u["implicit-assertion"]);
        await assertRejects(
          () => decryptClaims(decryptor, u.token, { implicitAssertion }),
          PasetoError,
          '"exp" must be present',
        );
        const { claims, footer } = await decryptClaims(decryptor, u.token, {
          implicitAssertion,
          nonExpiring: true,
        });
        assertEquals(claims, JSON.parse(u.payload!));
        assertEquals(footer, utf8(u.footer));
      }
    })
  );
});

PURPOSES.forEach((p) =>
  describe(`the claims of ${p.name}`, () => {
    describe("write", () => {
      it("should write the claims as a JSON object in UTF-8", async () => {
        const claims = {
          iss: "https://issuer.example",
          sub: "アリス",
          aud: "https://app.example",
          exp: "2039-01-01T01:00:00Z",
          nbf: "2039-01-01T00:00:00Z",
          iat: "2039-01-01T00:00:00Z",
          jti: "87IFSGFgPNtQNNuw0AtuLttPYFfYwOkjhqdWcLoYQHvL",
          data: { nested: [1, "two", null, true, 1.5, { x: "😀" }] },
        };
        const token = await p.write(claims, { now: NOW });
        // The members in their order, and nothing else.
        assertEquals(
          textOf(await p.payloadOf(token)),
          JSON.stringify(claims),
        );
        assertEquals((await p.read(token, { now: NOW })).claims, claims);
      });

      it("should give the claims an exp of 1 hour by default", async () => {
        const token = await p.write({ sub: "alice" }, { now: NOW });
        assertEquals(
          textOf(await p.payloadOf(token)),
          '{"sub":"alice","exp":"2039-01-01T01:00:00Z"}',
        );
      });

      it("should give the claims the exp of expiresIn", async () => {
        const cases: [number, string][] = [
          [1, "2039-01-01T00:00:01Z"],
          [300, "2039-01-01T00:05:00Z"],
          [86400 * 31, "2039-02-01T00:00:00Z"],
          // A whole second.
          [0.5, "2039-01-01T00:00:00Z"],
          [59.999, "2039-01-01T00:00:59Z"],
        ];
        for (const [expiresIn, exp] of cases) {
          const token = await p.write({ sub: "alice" }, {
            now: NOW,
            expiresIn,
          });
          assertEquals(
            textOf(await p.payloadOf(token)),
            `{"sub":"alice","exp":"${exp}"}`,
          );
        }
      });

      it("should count the exp from the clock", async () => {
        const before = Math.floor(Date.now() / 1000);
        const token = await p.write({}, { expiresIn: 600 });
        const after = Math.floor(Date.now() / 1000);
        const { exp } = JSON.parse(textOf(await p.payloadOf(token)));
        assertEquals(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(exp), true);
        const seconds = Date.parse(exp) / 1000;
        assertEquals(before + 600 <= seconds && seconds <= after + 600, true);
        // And is accepted by now.
        assertEquals((await p.read(token)).claims.exp, exp);
      });

      it("should leave the exp which the claims have", async () => {
        for (const opts of [{ now: NOW }, { now: NOW, expiresIn: 60 }]) {
          const token = await p.write(
            { exp: "2040-06-01T12:00:00+09:00" },
            opts,
          );
          assertEquals(
            textOf(await p.payloadOf(token)),
            '{"exp":"2040-06-01T12:00:00+09:00"}',
          );
        }
      });

      it("should give no exp to a token which is not to expire", async () => {
        const token = await p.write({ sub: "alice" }, { nonExpiring: true });
        assertEquals(textOf(await p.payloadOf(token)), '{"sub":"alice"}');
        // Which is rejected unless the application accepts one.
        await assertRejects(
          () => p.read(token),
          PasetoError,
          '"exp" must be present',
        );
        assertEquals(
          (await p.read(token, { nonExpiring: true })).claims,
          { sub: "alice" },
        );
        // An exp which the claims have is left.
        const expiring = await p.write(
          { exp: "2039-01-01T01:00:00Z" },
          { nonExpiring: true, now: NOW },
        );
        assertEquals(
          textOf(await p.payloadOf(expiring)),
          '{"exp":"2039-01-01T01:00:00Z"}',
        );
      });

      it("should not change the claims which are given", async () => {
        const claims: PasetoClaims = { sub: "alice" };
        await p.write(claims, { now: NOW });
        assertEquals(claims, { sub: "alice" });
        assertEquals(Object.keys(claims), ["sub"]);
      });

      it("should write the footer and take the implicit assertion", async () => {
        const footer = utf8('{"kid":"k6.lid.test"}');
        const implicitAssertion = utf8("tenant:test");
        const token = await p.write({ sub: "alice" }, {
          now: NOW,
          footer,
          implicitAssertion,
        });
        assertEquals(referenceDecode(token.split(".")[3]), footer);
        const res = await p.read(token, {
          now: NOW,
          implicitAssertion,
          footer,
        });
        assertEquals(res.claims.sub, "alice");
        assertEquals(res.footer, footer);
        await assertRejects(() => p.read(token, { now: NOW }), PasetoError);
        await assertRejects(
          () =>
            p.read(token, { now: NOW, implicitAssertion, footer: utf8("x") }),
          PasetoError,
          "the footer is not the one which is expected",
        );
      });

      it("should reject claims which are not an object", async () => {
        const values: unknown[] = [
          undefined,
          null,
          "claims",
          1,
          true,
          [],
          [{ sub: "alice" }],
        ];
        for (const value of values) {
          await assertRejects(
            () => p.write(value as PasetoClaims, { now: NOW }),
            PasetoError,
            "claims must be an object",
          );
        }
      });

      it("should reject a registered claim which is not of its type", async () => {
        for (const name of ["iss", "sub", "aud", "jti"]) {
          for (const value of [1, true, null, ["a"], { a: 1 }]) {
            await assertRejects(
              () => p.write({ [name]: value }, { now: NOW }),
              PasetoError,
              `"${name}" must be a string`,
            );
          }
        }
        const dates: unknown[] = [
          2177452800,
          null,
          true,
          "",
          "2039-01-01",
          "2039-01-01 00:00:00Z",
          "2039-01-01t00:00:00z",
          "2039-01-01T00:00:00",
          "2039-02-30T00:00:00Z",
          "Sat, 01 Jan 2039 00:00:00 GMT",
          ["2039-01-01T00:00:00Z"],
        ];
        for (const name of ["exp", "nbf", "iat"]) {
          for (const value of dates) {
            await assertRejects(
              () => p.write({ [name]: value }, { now: NOW }),
              PasetoError,
              `"${name}" must be a DateTime`,
            );
          }
        }
      });

      it("should check the claims as they are written", async () => {
        // A Date is written as a DateTime, which is what is checked.
        const token = await p.write(
          { exp: new Date("2039-01-01T01:00:00Z") as unknown as string },
          { now: NOW },
        );
        assertEquals(
          textOf(await p.payloadOf(token)),
          '{"exp":"2039-01-01T01:00:00.000Z"}',
        );
        assertEquals(
          (await p.read(token, { now: NOW })).claims.exp,
          "2039-01-01T01:00:00.000Z",
        );
        // A value which is written as nothing is not a claim.
        const without = await p.write(
          { sub: undefined, f: () => 1, s: Symbol("s") },
          { now: NOW },
        );
        assertEquals(
          textOf(await p.payloadOf(without)),
          '{"exp":"2039-01-01T01:00:00Z"}',
        );
        // A claim whose "toJSON" gives what is not of the type.
        await assertRejects(
          () =>
            p.write({ sub: { toJSON: () => 1 } as unknown as string }, {
              now: NOW,
            }),
          PasetoError,
          '"sub" must be a string',
        );
      });

      it("should reject an exp which is written as nothing, unless the token may never expire", async () => {
        // JSON.stringify leaves each of them out: the token would have no
        // "exp", and no default one either, as the claims have one.
        const values: unknown[] = [
          () => 1,
          Symbol("exp"),
          { toJSON: () => undefined },
        ];
        for (const exp of values) {
          for (const opts of [{ now: NOW }, { now: NOW, expiresIn: 60 }]) {
            await assertRejects(
              () => p.write({ sub: "alice", exp: exp as string }, opts),
              PasetoError,
              '"exp" must be a DateTime',
            );
          }
          // It is not a claim of a token which is not to expire, as any
          // other value which is written as nothing is not.
          const token = await p.write(
            { sub: "alice", exp: exp as string },
            { nonExpiring: true },
          );
          assertEquals(textOf(await p.payloadOf(token)), '{"sub":"alice"}');
        }
      });

      it("should reject claims which JSON cannot represent", async () => {
        const cyclic: Record<string, unknown> = {};
        cyclic.self = cyclic;
        const values: Record<string, unknown>[] = [
          { n: 10n },
          cyclic,
        ];
        for (const value of values) {
          await assertRejects(
            () => p.write(value, { now: NOW }),
            PasetoError,
            "claims must be what JSON can represent",
          );
        }
      });

      it("should reject claims which have toJSON, __proto__ or a lone surrogate", async () => {
        await assertRejects(
          () =>
            p.write(
              { toJSON: () => ({ sub: "mallory" }) } as unknown as PasetoClaims,
              { now: NOW },
            ),
          PasetoError,
          "claims must be what JSON can represent",
        );
        const own = JSON.parse('{"__proto__":{"sub":"mallory"}}');
        const nested = { data: JSON.parse('{"__proto__":1}') };
        for (const claims of [own, nested]) {
          await assertRejects(
            () => p.write(claims, { now: NOW }),
            PasetoError,
            'the claims must have no "__proto__"',
          );
        }
        for (const claims of [{ sub: "\ud800" }, { "\udc00": 1 }]) {
          await assertRejects(
            () => p.write(claims, { now: NOW }),
            PasetoError,
            "the claims must have no lone surrogate",
          );
        }
      });

      it("should not write a claim which the claims inherit", async () => {
        const claims = Object.create({ sub: "inherited", exp: "x" });
        claims.iss = "https://issuer.example";
        const token = await p.write(claims, { now: NOW });
        assertEquals(
          textOf(await p.payloadOf(token)),
          '{"iss":"https://issuer.example","exp":"2039-01-01T01:00:00Z"}',
        );
      });

      it("should reject options which are not valid", async () => {
        const claims = { sub: "alice" };
        for (const opts of [null, "1h", 3600, true]) {
          await assertRejects(
            () => p.write(claims, opts as unknown as undefined),
            PasetoError,
            "opts must be an object",
          );
        }
        for (const expiresIn of [0, -1, NaN, Infinity, "3600", null, 60n]) {
          await assertRejects(
            () => p.write(claims, { expiresIn: expiresIn as number }),
            PasetoError,
            "expiresIn must be a positive number of seconds",
          );
        }
        for (const nonExpiring of [0, 1, "true", null, {}]) {
          await assertRejects(
            () => p.write(claims, { nonExpiring: nonExpiring as boolean }),
            PasetoError,
            "nonExpiring must be a boolean",
          );
        }
        await assertRejects(
          () => p.write(claims, { nonExpiring: true, expiresIn: 60 }),
          PasetoError,
          "expiresIn must not be given with nonExpiring",
        );
        for (
          const now of [0, null, new Date(), "now", "2039-01-01", Date.now()]
        ) {
          await assertRejects(
            () => p.write(claims, { now: now as string }),
            PasetoError,
            "now must be a DateTime",
          );
        }
        await assertRejects(
          () => p.write(claims, { now: "9999-12-31T23:59:59Z" }),
          PasetoError,
          "expiresIn must be within the year 9999",
        );
        await assertRejects(
          () => p.write(claims, { footer: "footer" as unknown as Uint8Array }),
          PasetoError,
          "footer must be a Uint8Array",
        );
      });

      it("should not take an option which the options inherit", async () => {
        const inherited = Object.create({
          nonExpiring: true,
          expiresIn: 60,
          now: "2000-01-01T00:00:00Z",
        });
        inherited.now = NOW;
        const token = await p.write({}, inherited);
        assertEquals(
          textOf(await p.payloadOf(token)),
          '{"exp":"2039-01-01T01:00:00Z"}',
        );
      });
    });

    describe("read", () => {
      /** A token of the claims as they are, with no exp unless they have it. */
      const tokenOf = (claims: PasetoClaims) =>
        p.write(claims, { nonExpiring: true });

      it("should give the claims and the footer", async () => {
        const token = await p.write(
          { sub: "alice", admin: true },
          { now: NOW, footer: utf8("kid") },
        );
        const res = await p.read(token, { now: NOW });
        assertEquals(res.claims, {
          sub: "alice",
          admin: true,
          exp: "2039-01-01T01:00:00Z",
        });
        assertEquals(textOf(res.footer), "kid");
        assertEquals(Reflect.ownKeys(res).sort(), ["claims", "footer"]);
      });

      it("should accept a token until its exp, and not after", async () => {
        const token = await tokenOf({ exp: "2039-01-01T01:00:00Z" });
        for (
          const now of [
            "2039-01-01T00:00:00Z",
            "2039-01-01T00:59:59.999Z",
            // The current time is less than or equal to it.
            "2039-01-01T01:00:00Z",
            "2039-01-01T10:00:00+09:00",
          ]
        ) {
          assertEquals(
            (await p.read(token, { now })).claims.exp,
            "2039-01-01T01:00:00Z",
          );
        }
        for (
          const now of [
            "2039-01-01T01:00:00.001Z",
            "2039-01-01T01:00:01Z",
            "2039-01-01T10:00:01+09:00",
            "2040-01-01T00:00:00Z",
          ]
        ) {
          await assertRejects(
            () => p.read(token, { now }),
            PasetoError,
            'the token has expired ("exp")',
          );
        }
      });

      it("should reject a token which has no exp", async () => {
        const token = await tokenOf({ sub: "alice" });
        await assertRejects(
          () => p.read(token, { now: NOW }),
          PasetoError,
          '"exp" must be present',
        );
        await assertRejects(
          () => p.read(token, { now: NOW, nonExpiring: false }),
          PasetoError,
          '"exp" must be present',
        );
        assertEquals(
          (await p.read(token, { now: NOW, nonExpiring: true })).claims,
          { sub: "alice" },
        );
      });

      it("should check the exp of a token which may never expire", async () => {
        const token = await tokenOf({ exp: "2039-01-01T01:00:00Z" });
        await assertRejects(
          () =>
            p.read(token, { now: "2039-01-01T01:00:01Z", nonExpiring: true }),
          PasetoError,
          'the token has expired ("exp")',
        );
      });

      it("should reject a token before its nbf", async () => {
        const token = await tokenOf({ nbf: "2039-01-01T00:00:00Z" });
        const opts = { nonExpiring: true };
        for (
          const now of ["2038-12-31T23:59:59Z", "2038-12-31T23:59:59.999Z"]
        ) {
          await assertRejects(
            () => p.read(token, { ...opts, now }),
            PasetoError,
            'the token is not valid yet ("nbf")',
          );
        }
        for (const now of ["2039-01-01T00:00:00Z", "2039-01-01T00:00:01Z"]) {
          assertEquals(
            (await p.read(token, { ...opts, now })).claims.nbf,
            "2039-01-01T00:00:00Z",
          );
        }
      });

      it("should reject a token which is issued in the future", async () => {
        const token = await tokenOf({ iat: "2039-01-01T00:00:00Z" });
        const opts = { nonExpiring: true };
        await assertRejects(
          () => p.read(token, { ...opts, now: "2038-12-31T23:59:59Z" }),
          PasetoError,
          '"iat" must not be in the future',
        );
        assertEquals(
          (await p.read(token, { ...opts, now: NOW })).claims.iat,
          "2039-01-01T00:00:00Z",
        );
      });

      it("should allow the clocks to differ by clockTolerance", async () => {
        const token = await tokenOf({
          exp: "2039-01-01T01:00:00Z",
          nbf: "2039-01-01T00:00:00Z",
          iat: "2039-01-01T00:00:00Z",
        });
        const clockTolerance = 30;
        for (
          const now of [
            "2038-12-31T23:59:30Z",
            "2039-01-01T00:30:00Z",
            "2039-01-01T01:00:30Z",
          ]
        ) {
          assertEquals(
            (await p.read(token, { now, clockTolerance })).claims.exp,
            "2039-01-01T01:00:00Z",
          );
        }
        await assertRejects(
          () => p.read(token, { now: "2038-12-31T23:59:29Z", clockTolerance }),
          PasetoError,
          'the token is not valid yet ("nbf")',
        );
        await assertRejects(
          () => p.read(token, { now: "2039-01-01T01:00:31Z", clockTolerance }),
          PasetoError,
          'the token has expired ("exp")',
        );
        // None by default.
        await assertRejects(
          () => p.read(token, { now: "2038-12-31T23:59:59Z" }),
          PasetoError,
        );
      });

      it("should check the registered claims which are expected", async () => {
        const token = await tokenOf({
          iss: "https://issuer.example",
          sub: "alice",
          aud: "https://app.example",
          jti: "id-1",
        });
        const opts = { nonExpiring: true };
        const expected = {
          issuer: "https://issuer.example",
          subject: "alice",
          audience: "https://app.example",
          tokenId: "id-1",
        };
        assertEquals(
          (await p.read(token, { ...opts, ...expected })).claims.sub,
          "alice",
        );
        const cases: [keyof typeof expected, string, string][] = [
          ["issuer", "https://issuer.example/", "iss"],
          ["subject", "Alice", "sub"],
          ["audience", "https://app.example.evil", "aud"],
          ["tokenId", "id-2", "jti"],
        ];
        for (const [option, value, name] of cases) {
          assertEquals(
            (await p.read(token, { ...opts, [option]: expected[option] }))
              .claims[name],
            expected[option],
          );
          await assertRejects(
            () => p.read(token, { ...opts, ...expected, [option]: value }),
            PasetoError,
            `"${name}" must be "${value}"`,
          );
          // A token which has not the claim at all.
          const without = await tokenOf({ data: 1 });
          await assertRejects(
            () => p.read(without, { ...opts, [option]: expected[option] }),
            PasetoError,
            `"${name}" must be "${expected[option]}"`,
          );
        }
      });

      it("should reject a token which has not a claim which is required", async () => {
        const token = await p.write(
          { sub: "alice", admin: false, nothing: null },
          { now: NOW },
        );
        const res = await p.read(token, {
          now: NOW,
          requiredClaims: ["sub", "admin", "nothing", "exp"],
        });
        assertEquals(res.claims.sub, "alice");
        assertEquals(
          (await p.read(token, { now: NOW, requiredClaims: [] })).claims.sub,
          "alice",
        );
        for (const name of ["iat", "jti", "toString", "constructor", ""]) {
          await assertRejects(
            () => p.read(token, { now: NOW, requiredClaims: ["sub", name] }),
            PasetoError,
            `"${name}" must be present`,
          );
        }
      });

      it("should reject a registered claim which is not of its type", async () => {
        const payloads: [string, string][] = [
          ['{"exp":2177456400}', '"exp" must be a DateTime'],
          ['{"exp":"2039-01-01"}', '"exp" must be a DateTime'],
          ['{"exp":null}', '"exp" must be a DateTime'],
          [
            '{"exp":"2039-01-01T01:00:00Z","nbf":1}',
            '"nbf" must be a DateTime',
          ],
          [
            '{"exp":"2039-01-01T01:00:00Z","iat":"yesterday"}',
            '"iat" must be a DateTime',
          ],
          ['{"exp":"2039-01-01T01:00:00Z","iss":1}', '"iss" must be a string'],
          [
            '{"exp":"2039-01-01T01:00:00Z","sub":null}',
            '"sub" must be a string',
          ],
          [
            '{"exp":"2039-01-01T01:00:00Z","aud":["a"]}',
            '"aud" must be a string',
          ],
          [
            '{"exp":"2039-01-01T01:00:00Z","jti":{}}',
            '"jti" must be a string',
          ],
        ];
        for (const [payload, message] of payloads) {
          const token = await p.writeRaw(utf8(payload));
          await assertRejects(
            () => p.read(token, { now: NOW, nonExpiring: true }),
            PasetoError,
            message,
          );
        }
      });

      it("should reject a payload which is not a JSON object in UTF-8", async () => {
        const payloads: Uint8Array[] = [
          new Uint8Array(0),
          utf8("PASETO ☃\u0000message"),
          utf8("null"),
          utf8("1"),
          utf8('"claims"'),
          utf8("[]"),
          utf8('[{"exp":"2039-01-01T01:00:00Z"}]'),
          utf8('{"exp":"2039-01-01T01:00:00Z"'),
          utf8('{"exp":"2039-01-01T01:00:00Z"}}'),
          utf8("{'exp':'2039-01-01T01:00:00Z'}"),
          // A byte order mark.
          Uint8Array.of(0xef, 0xbb, 0xbf, 0x7b, 0x7d),
          // Not UTF-8: a lone continuation octet, and an overlong encoding.
          Uint8Array.of(0x7b, 0x22, 0x80, 0x22, 0x3a, 0x31, 0x7d),
          Uint8Array.of(0x7b, 0x22, 0xc0, 0xaf, 0x22, 0x3a, 0x31, 0x7d),
          // UTF-16.
          Uint8Array.of(0x7b, 0x00, 0x7d, 0x00),
        ];
        for (const payload of payloads) {
          const token = await p.writeRaw(payload);
          await assertRejects(
            () => p.read(token, { now: NOW, nonExpiring: true }),
            PasetoError,
            "the payload must be a JSON object",
          );
        }
      });

      it("should reject claims which have __proto__, a lone surrogate or two members of one name", async () => {
        const cases: [string, string][] = [
          [
            '{"__proto__":{"admin":true}}',
            'the claims must have no "__proto__"',
          ],
          [
            '{"a":{"b":[{"__proto__":1}]}}',
            'the claims must have no "__proto__"',
          ],
          ['{"\\u005f_proto__":1}', 'the claims must have no "__proto__"'],
          ['{"sub":"\\ud800"}', "the claims must have no lone surrogate"],
          ['{"\\udfff":1}', "the claims must have no lone surrogate"],
          [
            '{"sub":"alice","sub":"mallory"}',
            "the claims must have no two members of one name",
          ],
          [
            '{"sub":"alice","s\\u0075b":"mallory"}',
            "the claims must have no two members of one name",
          ],
          [
            '{"a":[{"x":1,"x":2}]}',
            "the claims must have no two members of one name",
          ],
        ];
        for (const [payload, message] of cases) {
          const token = await p.writeRaw(utf8(payload));
          await assertRejects(
            () => p.read(token, { now: NOW, nonExpiring: true }),
            PasetoError,
            message,
          );
        }
        // The same name in two objects is not twice in one.
        const token = await p.writeRaw(utf8('{"a":{"x":1},"b":{"x":2}}'));
        assertEquals(
          (await p.read(token, { nonExpiring: true })).claims,
          { a: { x: 1 }, b: { x: 2 } },
        );
      });

      it("should not take a claim which the claims inherit for one of the token", async () => {
        const token = await p.writeRaw(utf8("{}"));
        const names = ["toString", "constructor", "hasOwnProperty", "valueOf"];
        for (const name of names) {
          await assertRejects(
            () => p.read(token, { nonExpiring: true, requiredClaims: [name] }),
            PasetoError,
            `"${name}" must be present`,
          );
        }
      });

      it("should give claims whose objects have no prototype", async () => {
        const json = '{"sub":"alice","a":{"b":[{"c":{}}]},"roles":["x"]}';
        const token = await p.writeRaw(utf8(json));
        const { claims } = await p.read(token, { nonExpiring: true });
        const a = claims.a as { b: [{ c: object }] };
        for (const object of [claims, a, a.b[0], a.b[0].c]) {
          assertEquals(Object.getPrototypeOf(object), null);
        }
        // An array is an array.
        assertEquals(Array.isArray(a.b), true);
        assertEquals(Array.isArray(claims.roles), true);
        // Nothing but what the token has: not what a plain object inherits.
        const names = [
          "toString",
          "constructor",
          "hasOwnProperty",
          "__proto__",
        ];
        for (const name of names) {
          assertEquals(claims[name], undefined);
          assertEquals(name in claims, false);
        }
        assertEquals(Object.keys(claims), ["sub", "a", "roles"]);
        assertEquals(JSON.stringify(claims), json);
        assertEquals({ ...claims }.sub, "alice");
      });

      it("should check as well with JSON.parse of LLRT, which takes __proto__ for the prototype", async () => {
        const json = '{"sub":"alice","a":{"b":[{"c":{}}]}}';
        const tokens: [string, string][] = [];
        for (
          const [text, message] of [
            [
              '{"sub":"alice","a":[{"b":"\\ud800"}]}',
              "the claims must have no lone surrogate",
            ],
            [
              '{"sub":"alice","a":{"\\udc00":1}}',
              "the claims must have no lone surrogate",
            ],
            [
              '{"sub":"alice","__proto__":{"admin":true}}',
              'the claims must have no "__proto__"',
            ],
            [
              '{"__proto__":null,"sub":"alice"}',
              'the claims must have no "__proto__"',
            ],
            [
              '{"sub":"alice","\\u005f_proto__":{"admin":true}}',
              'the claims must have no "__proto__"',
            ],
            [
              '{"sub":"alice","a":[{"__proto__":{"x":1}}]}',
              'the claims must have no "__proto__"',
            ],
          ]
        ) {
          tokens.push([await p.writeRaw(utf8(text)), message]);
        }
        const token = await p.writeRaw(utf8(json));
        await withLlrtJsonParse(async () => {
          // What the replacement does.
          const polluting = JSON.parse('{"a":1,"__proto__":{"x":1}}');
          assertEquals(Object.keys(polluting), ["a"]);
          assertEquals(polluting.x, 1);

          const { claims } = await p.read(token, { nonExpiring: true });
          const a = claims.a as { b: [{ c: object }] };
          for (const object of [claims, a, a.b[0], a.b[0].c]) {
            assertEquals(Object.getPrototypeOf(object), null);
          }
          assertEquals(JSON.stringify(claims), json);
          for (const [rejected, message] of tokens) {
            await assertRejects(
              () => p.read(rejected, { nonExpiring: true }),
              PasetoError,
              message,
            );
          }
          // Nor does what writes the claims, which checks what it writes.
          await assertRejects(
            () => p.write({ sub: "\ud800" }),
            PasetoError,
            "the claims must have no lone surrogate",
          );
          // An own member named "__proto__", which an object literal makes
          // with a computed name.
          for (
            const claims of [
              { sub: "alice", ["__proto__"]: { admin: true } },
              { sub: "alice", a: [{ ["__proto__"]: null }] },
            ]
          ) {
            await assertRejects(
              () => p.write(claims),
              PasetoError,
              'the claims must have no "__proto__"',
            );
          }
        });
      });

      it("should take claims deeper than what a recursion would take", async () => {
        let deep: unknown = [];
        for (let i = 1; i < 4000; i++) {
          deep = [deep];
        }
        const { claims } = await p.read(await p.write({ sub: "a", x: deep }));
        assertEquals(JSON.stringify(claims.x), JSON.stringify(deep));
        // Far deeper, as what reads a token is given it: one level is two
        // characters.
        const depth = 100000;
        const json = `{"sub":"a","x":${"[".repeat(depth)}${"]".repeat(depth)}}`;
        const read = await p.read(await p.writeRaw(utf8(json)), {
          nonExpiring: true,
        });
        let x = read.claims.x;
        let levels = 0;
        for (; Array.isArray(x) && x.length > 0; levels++) {
          x = x[0];
        }
        assertEquals(levels, depth - 1);
        // Deeper than what JSON.stringify takes: not a RangeError.
        for (let i = 0; i < 1000000; i++) {
          deep = [deep];
        }
        await assertRejects(
          () => p.write({ sub: "a", x: deep }),
          PasetoError,
          "claims must be what JSON can represent",
        );
      });

      it("should not give a claim which Object.prototype is polluted with", async () => {
        const token = await p.writeRaw(utf8('{"sub":"alice","profile":{}}'));
        const proto = Object.prototype as Record<string, unknown>;
        proto.admin = true;
        try {
          // A plain object has it, as one of JSON.parse would.
          assertEquals(({} as Record<string, unknown>).admin, true);
          const { claims } = await p.read(token, { nonExpiring: true });
          assertEquals(claims.admin, undefined);
          assertEquals("admin" in claims, false);
          const profile = claims.profile as Record<string, unknown>;
          assertEquals(profile.admin, undefined);
          assertEquals(claims.sub, "alice");
          // Nor is it one which the token has to have.
          await assertRejects(
            () =>
              p.read(token, { nonExpiring: true, requiredClaims: ["admin"] }),
            PasetoError,
            '"admin" must be present',
          );
        } finally {
          delete proto.admin;
        }
        assertEquals(({} as Record<string, unknown>).admin, undefined);
      });

      it("should not look at the claims of a token which is not authentic", async () => {
        const token = await p.writeRaw(utf8("not JSON"));
        const last = token.at(-1) === "A" ? "Q" : "A";
        const changed = `${token.slice(0, -1)}${last}`;
        const error = await assertRejects(
          () => p.read(changed, { nonExpiring: true }),
          PasetoError,
        );
        assertEquals(
          error.message === "the payload must be a JSON object",
          false,
        );
      });

      it("should reject options which are not valid, before the token is read", async () => {
        // What is not a token at all: the options are rejected first.
        const token = "not a token";
        for (const opts of [null, "1h", 3600, true]) {
          await assertRejects(
            () => p.read(token, opts as unknown as undefined),
            PasetoError,
            "opts must be an object",
          );
        }
        for (const clockTolerance of [-1, NaN, Infinity, "30", null, 30n]) {
          await assertRejects(
            () => p.read(token, { clockTolerance: clockTolerance as number }),
            PasetoError,
            "clockTolerance must be a non-negative number of seconds",
          );
        }
        for (const nonExpiring of [0, 1, "true", null] as unknown[]) {
          await assertRejects(
            () => p.read(token, { nonExpiring: nonExpiring as boolean }),
            PasetoError,
            "nonExpiring must be a boolean",
          );
        }
        for (const now of [0, null, new Date(), "now", "2039-01-01"]) {
          await assertRejects(
            () => p.read(token, { now: now as string }),
            PasetoError,
            "now must be a DateTime",
          );
        }
        for (
          const requiredClaims of ["sub", null, 1, {}, ["sub", 1], [null]]
        ) {
          await assertRejects(
            () => p.read(token, { requiredClaims: requiredClaims as string[] }),
            PasetoError,
            "requiredClaims must be an array of strings",
          );
        }
        for (const name of ["issuer", "subject", "audience", "tokenId"]) {
          for (const value of [1, null, ["a"], {}]) {
            await assertRejects(
              () => p.read(token, { [name]: value }),
              PasetoError,
              `${name} must be a string`,
            );
          }
        }
        await assertRejects(
          () => p.read(token),
          PasetoError,
          "token must have three or four parts",
        );
      });

      it("should not take an option which the options inherit", async () => {
        const token = await tokenOf({ sub: "alice" });
        const inherited = Object.create({
          nonExpiring: true,
          issuer: "nobody",
          requiredClaims: ["jti"],
        });
        await assertRejects(
          () => p.read(token, inherited),
          PasetoError,
          '"exp" must be present',
        );
        inherited.nonExpiring = true;
        assertEquals((await p.read(token, inherited)).claims, { sub: "alice" });
      });

      it("should give claims which have nothing of the application", async () => {
        const token = await tokenOf({ data: { list: [1, 2] } });
        const first = (await p.read(token, { nonExpiring: true })).claims;
        (first.data as { list: number[] }).list.push(3);
        first.sub = "mallory";
        const second = (await p.read(token, { nonExpiring: true })).claims;
        assertEquals(second, { data: { list: [1, 2] } });
      });
    });
  })
);
