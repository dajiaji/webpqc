import { assertEquals, assertInstanceOf, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  decodeJwsHeader,
  JoseError,
  type JwsSigner,
  type JwsVerifier,
  type JwtClaims,
  type JwtVerifyOptions,
  signJws,
  signJwt,
  verifyJwt,
} from "../mod.ts";
import * as jwtModule from "../jwt.ts";
import { referenceEncode, withLlrtJsonParse } from "./utils.ts";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

/** A signature of no algorithm: SHA-256 of the message. */
const digest = async (msg: Uint8Array): Promise<Uint8Array> =>
  new Uint8Array(
    await crypto.subtle.digest("SHA-256", msg as Uint8Array<ArrayBuffer>),
  );

const signer: JwsSigner = { alg: "ML-DSA-65", sign: digest };

const verifier: JwsVerifier = {
  alg: "ML-DSA-65",
  verify: async (sig, msg) =>
    referenceEncode(sig) === referenceEncode(await digest(msg)),
};

/** A verifier which says that every signature is not valid. */
const rejectingVerifier: JwsVerifier = {
  alg: "ML-DSA-65",
  verify: () => false,
};

/** A JWT whose payload is a JSON text as it is: valid or not. */
const jwtOfText = (json: string): Promise<string> =>
  signJws(signer, utf8(json));

/** The current time of the tests, which is given as the option `now`. */
const NOW = 1_800_000_000;

/** Claims which are valid at NOW. */
const CLAIMS: JwtClaims = {
  iss: "https://issuer.example",
  sub: "alice",
  aud: "https://app.example",
  iat: NOW - 10,
  nbf: NOW - 10,
  exp: NOW + 60,
  jti: "id-1",
};

/** The options which CLAIMS are valid for. */
const OPTS: JwtVerifyOptions = { now: NOW, audience: "https://app.example" };

/** Signs claims, and verifies them with options: at NOW by default. */
async function roundTrip(
  claims: JwtClaims,
  opts: JwtVerifyOptions = { now: NOW },
): Promise<JwtClaims> {
  return (await verifyJwt(verifier, await signJwt(signer, claims), opts))
    .claims;
}

async function rejectsWith(
  fn: () => Promise<unknown>,
  message: string,
): Promise<void> {
  await assertRejects(fn, JoseError, message);
}

describe("JWT", () => {
  describe("the module", () => {
    it("should export what is for JWT from @webpqc/jose/jwt", () => {
      assertEquals(Object.keys(jwtModule).sort(), [
        "JoseError",
        "signJwt",
        "verifyJwt",
      ]);
    });
  });

  describe("signJwt and verifyJwt", () => {
    it("should sign a JWT which it verifies", async () => {
      const jwt = await signJwt(signer, CLAIMS, {
        header: { typ: "JWT", kid: "k" },
      });
      const { header, claims } = await verifyJwt(verifier, jwt, {
        ...OPTS,
        typ: "JWT",
        issuer: "https://issuer.example",
        subject: "alice",
        requiredClaims: ["exp", "iat", "jti"],
        maxTokenAge: 60,
      });
      assertEquals(header, { alg: "ML-DSA-65", typ: "JWT", kid: "k" });
      assertEquals(claims, CLAIMS);
    });

    it("should write the claims as JSON in the payload of a JWS", async () => {
      const claims = { sub: "alice", n: 1, nested: { a: [1, "b"] } };
      const jwt = await signJwt(signer, claims);
      assertEquals(
        jwt.split(".")[1],
        referenceEncode(utf8(JSON.stringify(claims))),
      );
    });

    it("should take a JWT with no claim", async () => {
      assertEquals(await roundTrip({}, { now: NOW }), {});
    });

    it("should take a JWT with no exp by default", async () => {
      assertEquals(await roundTrip({ sub: "alice" }), { sub: "alice" });
    });

    it("should take any other claim as it is", async () => {
      const claims = { x: null, y: [true, 1.5, "s"], z: { exp: "not a date" } };
      assertEquals(await roundTrip(claims), claims);
    });

    it("should take NumericDates which are not integers", async () => {
      const claims = { exp: NOW + 0.5, iat: NOW - 0.5, nbf: NOW };
      assertEquals(await roundTrip(claims), claims);
    });

    it("should take the current time by default", async () => {
      const now = Math.floor(Date.now() / 1000);
      const jwt = await signJwt(signer, { iat: now, exp: now + 60 });
      await verifyJwt(verifier, jwt);
      await rejectsWith(
        async () =>
          verifyJwt(verifier, await signJwt(signer, { exp: now - 60 })),
        'the JWT has expired ("exp")',
      );
      await rejectsWith(
        async () =>
          verifyJwt(verifier, await signJwt(signer, { iat: now + 600 })),
        '"iat" must not be in the future',
      );
    });
  });

  describe("signJwt", () => {
    it("should throw for claims which are not an object", async () => {
      for (const claims of [undefined, null, 0, "{}", true, [], [1]]) {
        await rejectsWith(
          () => signJwt(signer, claims as unknown as JwtClaims),
          "claims must be an object",
        );
      }
    });

    it("should throw for a registered claim which is not of its type", async () => {
      const cases: [JwtClaims, string][] = [
        [{ exp: "1" as unknown as number }, '"exp" must be a number'],
        [{ exp: NaN }, '"exp" must be a number'],
        [{ nbf: Infinity }, '"nbf" must be a number'],
        [{ iat: null as unknown as number }, '"iat" must be a number'],
        [{ iat: new Date() as unknown as number }, '"iat" must be a number'],
        [{ iss: 1 as unknown as string }, '"iss" must be a string'],
        [{ sub: null as unknown as string }, '"sub" must be a string'],
        [{ jti: ["a"] as unknown as string }, '"jti" must be a string'],
        [
          { aud: 1 as unknown as string },
          '"aud" must be a string or an array of strings',
        ],
        [
          { aud: ["a", 1] as unknown as string[] },
          '"aud" must be a string or an array of strings',
        ],
        [
          { aud: { 0: "a", length: 1 } as unknown as string[] },
          '"aud" must be a string or an array of strings',
        ],
      ];
      for (const [claims, message] of cases) {
        await rejectsWith(() => signJwt(signer, claims), message);
      }
    });

    it("should throw for claims which JSON cannot represent", async () => {
      const cyclic: Record<string, unknown> = {};
      cyclic.self = cyclic;
      for (
        const claims of [{ n: 1n }, { exp: 1n }, { x: cyclic }] as JwtClaims[]
      ) {
        await rejectsWith(
          () => signJwt(signer, claims),
          "claims must be what JSON can represent",
        );
      }
    });

    it("should check the claims as they are written", async () => {
      // A toJSON of a claim before "aud" changes the array of "aud", which
      // the claims share with the application, while they are written.
      const aud = ["app"];
      const changing = {
        x: {
          toJSON() {
            aud.push(1 as unknown as string);
            return 0;
          },
        },
        aud,
      };
      await rejectsWith(
        () => signJwt(signer, changing),
        '"aud" must be a string or an array of strings',
      );
      // And the other way: what is written is a string, which verifyJwt takes.
      const fixed = ["app", 1 as unknown as string];
      const jwt = await signJwt(signer, {
        x: {
          toJSON() {
            fixed.pop();
            return 0;
          },
        },
        aud: fixed,
      });
      assertEquals(
        (await verifyJwt(verifier, jwt, { now: NOW, audience: "app" })).claims,
        { x: 0, aud: ["app"] },
      );
    });

    it("should check what a getter gives once, as it is written", async () => {
      let calls = 0;
      const claims = {
        get aud(): unknown {
          return calls++ === 0 ? "app" : 1;
        },
      } as unknown as JwtClaims;
      const jwt = await signJwt(signer, claims);
      assertEquals(calls, 1);
      assertEquals(
        (await verifyJwt(verifier, jwt, { now: NOW, audience: "app" })).claims,
        { aud: "app" },
      );
    });

    it("should check a claim which toJSON gives", async () => {
      const exp = { toJSON: () => NOW + 60 } as unknown as number;
      const jwt = await signJwt(signer, { exp });
      assertEquals((await verifyJwt(verifier, jwt, { now: NOW })).claims, {
        exp: NOW + 60,
      });
      await rejectsWith(
        () =>
          signJwt(signer, {
            iat: { toJSON: () => "now" } as unknown as number,
          }),
        '"iat" must be a number',
      );
    });

    it("should throw for claims which have toJSON", async () => {
      await rejectsWith(
        () =>
          signJwt(signer, {
            sub: "alice",
            toJSON: () => ({ sub: "mallory" }),
          } as unknown as JwtClaims),
        "claims must be what JSON can represent",
      );
    });

    it("should throw for __proto__ or a lone surrogate at any depth", async () => {
      await rejectsWith(
        () => signJwt(signer, JSON.parse('{"__proto__":{"admin":true}}')),
        'the claims must have no "__proto__"',
      );
      await rejectsWith(
        () => signJwt(signer, { x: JSON.parse('{"__proto__":1}') }),
        'the claims must have no "__proto__"',
      );
      await rejectsWith(
        () => signJwt(signer, { sub: "\ud800" }),
        "the claims must have no lone surrogate",
      );
      await rejectsWith(
        () => signJwt(signer, { x: ["\udc00"] }),
        "the claims must have no lone surrogate",
      );
    });

    it("should write only the own claims of the object", async () => {
      const claims = Object.create({ admin: true, exp: "x" });
      claims.sub = "alice";
      const jwt = await signJwt(signer, claims);
      assertEquals((await verifyJwt(verifier, jwt, { now: NOW })).claims, {
        sub: "alice",
      });
    });

    it("should read no claim of a polluted Object.prototype", async () => {
      const proto = Object.prototype as Record<string, unknown>;
      proto.exp = "not a number";
      proto.toJSON = () => ({});
      try {
        const jwt = await signJwt(signer, { sub: "alice" });
        assertEquals(
          jwt.split(".")[1],
          referenceEncode(utf8('{"sub":"alice"}')),
        );
      } finally {
        delete proto.exp;
        delete proto.toJSON;
      }
    });

    it("should throw for what signJws throws for", async () => {
      await rejectsWith(
        () => signJwt({ alg: "none", sign: digest }, {}),
        '"alg" of signer must be a string, which is neither empty nor "none"',
      );
      await rejectsWith(
        () => signJwt(signer, {}, { header: { crit: ["exp"] as never } }),
        '"crit" is not supported',
      );
    });
  });

  describe("verifyJwt", () => {
    describe("the options", () => {
      it("should throw for options which are not an object", async () => {
        const jwt = await signJwt(signer, {});
        for (const opts of [null, 0, "now", true]) {
          await rejectsWith(
            () => verifyJwt(verifier, jwt, opts as JwtVerifyOptions),
            "opts must be an object",
          );
        }
      });

      it("should throw for a time or a duration which is not valid", async () => {
        const jwt = await signJwt(signer, {});
        for (const name of ["now", "clockTolerance", "maxTokenAge"]) {
          for (const value of [-1, NaN, Infinity, "1", null, 1n]) {
            await rejectsWith(
              () => verifyJwt(verifier, jwt, { [name]: value }),
              `${name} must be a non-negative number of seconds`,
            );
          }
        }
      });

      it("should throw for an issuer, a subject or an audience which is not a string", async () => {
        const jwt = await signJwt(signer, {});
        for (const name of ["issuer", "subject", "audience"]) {
          for (const value of [1, null, ["a"]]) {
            await rejectsWith(
              () => verifyJwt(verifier, jwt, { [name]: value }),
              `${name} must be a string`,
            );
          }
        }
      });

      it("should throw for requiredClaims which are not an array of strings", async () => {
        const jwt = await signJwt(signer, {});
        for (
          const value of ["exp", ["exp", 1], null, { 0: "exp", length: 1 }]
        ) {
          await rejectsWith(
            () =>
              verifyJwt(verifier, jwt, {
                requiredClaims: value as string[],
              }),
            "requiredClaims must be an array of strings",
          );
        }
      });

      it("should check the options before the JWT", async () => {
        await rejectsWith(
          () => verifyJwt(verifier, "not a JWT", { clockTolerance: -1 }),
          "clockTolerance must be a non-negative number of seconds",
        );
      });

      it("should read no option of a polluted Object.prototype", async () => {
        const jwt = await signJwt(signer, { iat: NOW - 3600 });
        const proto = Object.prototype as Record<string, unknown>;
        for (
          const [name, value] of [
            ["maxTokenAge", 1],
            ["requiredClaims", ["exp"]],
            ["issuer", "x"],
            ["audience", "x"],
            ["clockTolerance", -1],
          ] as const
        ) {
          proto[name] = value;
          try {
            await verifyJwt(verifier, jwt, { now: NOW });
          } finally {
            delete proto[name];
          }
        }
      });

      it("should sign no header of a polluted Object.prototype", async () => {
        const proto = Object.prototype as Record<string, unknown>;
        let jwt: string;
        proto.header = { typ: "at+jwt" };
        try {
          jwt = await signJwt(signer, {}, {});
        } finally {
          delete proto.header;
        }
        assertEquals(decodeJwsHeader(jwt).typ, undefined);
      });

      it("should pass the options of the JWS to verifyJws", async () => {
        const jwt = await signJwt(signer, {}, { header: { typ: "JWT" } });
        await verifyJwt(verifier, jwt, { typ: "application/jwt" });
        await rejectsWith(
          () => verifyJwt(verifier, jwt, { typ: "at+jwt" }),
          '"typ" must be "at+jwt"',
        );
        await rejectsWith(
          () => verifyJwt(verifier, jwt, { maxLength: 10 }),
          "jws must be at most 10 characters",
        );
      });
    });

    describe("the JWS", () => {
      it("should throw for what verifyJws throws for", async () => {
        const jwt = await signJwt(signer, CLAIMS);
        await rejectsWith(
          () => verifyJwt(rejectingVerifier, jwt, OPTS),
          "the signature is not valid",
        );
        await rejectsWith(
          () => verifyJwt({ ...verifier, alg: "ML-DSA-44" }, jwt, OPTS),
          '"alg" must be "ML-DSA-44"',
        );
        await rejectsWith(
          () => verifyJwt(verifier, `${jwt}.x`, OPTS),
          "jws must be a string of three parts",
        );
      });

      it("should look at no claim of a JWT whose signature is not valid", async () => {
        // Claims which would be rejected, of a JWT which is not signed.
        for (const json of ["[]", '{"exp":0}', '{"a":1,"a":2}']) {
          await rejectsWith(
            async () => verifyJwt(rejectingVerifier, await jwtOfText(json)),
            "the signature is not valid",
          );
        }
      });
    });

    describe("the payload", () => {
      it("should throw for a payload which is not a JSON object", async () => {
        for (const json of ["", "[]", "1", '"s"', "null", "{", "{}x", "﻿{}"]) {
          await rejectsWith(
            async () => verifyJwt(verifier, await jwtOfText(json)),
            "the payload must be a JSON object",
          );
        }
      });

      it("should throw for a payload which is not UTF-8", async () => {
        const jwt = await signJws(signer, new Uint8Array([0x7b, 0xff, 0x7d]));
        await rejectsWith(
          () => verifyJwt(verifier, jwt),
          "the payload must be a JSON object",
        );
      });

      it("should throw for two members of one name at any depth", async () => {
        for (
          const json of [
            '{"sub":"alice","sub":"bob"}',
            '{"sub":"alice","s\\u0075b":"bob"}',
            '{"x":{"a":1,"a":2}}',
          ]
        ) {
          await rejectsWith(
            async () => verifyJwt(verifier, await jwtOfText(json)),
            "the claims must have no two members of one name",
          );
        }
      });

      it("should throw for __proto__ or a lone surrogate at any depth", async () => {
        await rejectsWith(
          async () =>
            verifyJwt(verifier, await jwtOfText('{"x":{"__proto__":{}}}')),
          'the claims must have no "__proto__"',
        );
        await rejectsWith(
          async () => verifyJwt(verifier, await jwtOfText('{"sub":"\\ud800"}')),
          "the claims must have no lone surrogate",
        );
      });

      it("should throw for __proto__ as well with JSON.parse of LLRT, which takes it for the prototype", async () => {
        const jwts = [
          await jwtOfText('{"sub":"alice","__proto__":{"admin":true}}'),
          await jwtOfText('{"x":[{"\\u005f_proto__":null}]}'),
        ];
        await withLlrtJsonParse(async () => {
          for (const jwt of jwts) {
            await rejectsWith(
              () => verifyJwt(verifier, jwt),
              'the claims must have no "__proto__"',
            );
          }
          // An own member named "__proto__", which an object literal makes
          // with a computed name.
          await rejectsWith(
            () => signJwt(signer, { sub: "alice", ["__proto__"]: {} }),
            'the claims must have no "__proto__"',
          );
        });
      });

      it("should take claims deeper than what a recursion would take", async () => {
        let deep: unknown = [];
        for (let i = 1; i < 4000; i++) {
          deep = [deep];
        }
        const claims = await roundTrip({ sub: "alice", x: deep });
        assertEquals(JSON.stringify(claims.x), JSON.stringify(deep));
      });
    });

    describe("the registered claims", () => {
      it("should throw for one which is not of its type", async () => {
        const cases: [string, string][] = [
          ['{"exp":"1"}', '"exp" must be a number'],
          ['{"exp":1e999}', '"exp" must be a number'],
          ['{"nbf":null}', '"nbf" must be a number'],
          ['{"iat":[1]}', '"iat" must be a number'],
          ['{"iss":1}', '"iss" must be a string'],
          ['{"sub":{}}', '"sub" must be a string'],
          ['{"jti":true}', '"jti" must be a string'],
          ['{"aud":1}', '"aud" must be a string or an array of strings'],
          [
            '{"aud":["a",null]}',
            '"aud" must be a string or an array of strings',
          ],
        ];
        for (const [json, message] of cases) {
          await rejectsWith(
            async () => verifyJwt(verifier, await jwtOfText(json), OPTS),
            message,
          );
        }
      });

      it("should check one of a JWT only, and not of a polluted Object.prototype", async () => {
        const proto = Object.prototype as Record<string, unknown>;
        proto.exp = 0;
        proto.aud = "x";
        try {
          assertEquals(await roundTrip({ sub: "alice" }, { now: NOW }), {
            sub: "alice",
          });
        } finally {
          delete proto.exp;
          delete proto.aud;
        }
      });
    });

    describe("the claims which are given", () => {
      it("should be objects which have no prototype, as the header is", async () => {
        const json = '{"sub":"alice","a":{"b":[{"c":{}}]},"roles":["x"]}';
        const { header, claims } = await verifyJwt(
          verifier,
          await jwtOfText(json),
          { now: NOW },
        );
        const a = claims.a as { b: [{ c: object }] };
        for (const object of [header, claims, a, a.b[0], a.b[0].c]) {
          assertEquals(Object.getPrototypeOf(object), null);
        }
        // An array is an array.
        assertEquals(Array.isArray(a.b), true);
        assertEquals(Array.isArray(claims.roles), true);
        // Nothing but what the JWT has: not what a plain object inherits.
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

      it("should have no claim which Object.prototype is polluted with", async () => {
        const jwt = await jwtOfText('{"sub":"alice","profile":{}}');
        const proto = Object.prototype as Record<string, unknown>;
        proto.admin = true;
        try {
          // A plain object has it, as one of JSON.parse would.
          assertEquals(({} as Record<string, unknown>).admin, true);
          const { header, claims } = await verifyJwt(verifier, jwt, {
            now: NOW,
          });
          assertEquals(claims.admin, undefined);
          assertEquals("admin" in claims, false);
          const profile = claims.profile as Record<string, unknown>;
          assertEquals(profile.admin, undefined);
          assertEquals(header.admin, undefined);
          assertEquals(claims.sub, "alice");
          // Nor is it one which the JWT has to have.
          await rejectsWith(
            () =>
              verifyJwt(verifier, jwt, {
                now: NOW,
                requiredClaims: ["admin"],
              }),
            '"admin" must be present',
          );
        } finally {
          delete proto.admin;
        }
      });

      it("should be as they are written by signJwt, which gives the claims of the application back as they are", async () => {
        // What signs parses what it writes, to check it: the claims of the
        // application are not changed.
        const claims = { sub: "alice", profile: { roles: ["x"] } };
        const jwt = await signJwt(signer, claims);
        assertEquals(Object.getPrototypeOf(claims), Object.prototype);
        assertEquals(Object.getPrototypeOf(claims.profile), Object.prototype);
        assertEquals(
          JSON.stringify((await verifyJwt(verifier, jwt, { now: NOW })).claims),
          JSON.stringify(claims),
        );
      });
    });

    describe("exp", () => {
      it("should take a JWT before exp", async () => {
        await roundTrip({ exp: NOW + 1 });
      });

      it("should throw for a JWT on or after exp", async () => {
        for (const exp of [NOW, NOW - 1, 0]) {
          await rejectsWith(
            () => roundTrip({ exp }),
            'the JWT has expired ("exp")',
          );
        }
      });

      it("should allow clockTolerance", async () => {
        await roundTrip({ exp: NOW - 29 }, { now: NOW, clockTolerance: 30 });
        await rejectsWith(
          () => roundTrip({ exp: NOW - 30 }, { now: NOW, clockTolerance: 30 }),
          'the JWT has expired ("exp")',
        );
      });
    });

    describe("nbf", () => {
      it("should take a JWT on or after nbf", async () => {
        await roundTrip({ nbf: NOW });
        await roundTrip({ nbf: NOW - 1 });
      });

      it("should throw for a JWT before nbf", async () => {
        await rejectsWith(
          () => roundTrip({ nbf: NOW + 1 }),
          'the JWT is not valid yet ("nbf")',
        );
      });

      it("should allow clockTolerance", async () => {
        await roundTrip({ nbf: NOW + 30 }, { now: NOW, clockTolerance: 30 });
        await rejectsWith(
          () => roundTrip({ nbf: NOW + 31 }, { now: NOW, clockTolerance: 30 }),
          'the JWT is not valid yet ("nbf")',
        );
      });
    });

    describe("iat", () => {
      it("should take a JWT issued on or before the current time", async () => {
        await roundTrip({ iat: NOW });
        await roundTrip({ iat: 0 });
      });

      it("should throw for a JWT issued in the future", async () => {
        await rejectsWith(
          () => roundTrip({ iat: NOW + 1 }),
          '"iat" must not be in the future',
        );
      });

      it("should allow clockTolerance", async () => {
        await roundTrip({ iat: NOW + 30 }, { now: NOW, clockTolerance: 30 });
        await rejectsWith(
          () => roundTrip({ iat: NOW + 31 }, { now: NOW, clockTolerance: 30 }),
          '"iat" must not be in the future',
        );
      });
    });

    describe("maxTokenAge", () => {
      it("should take a JWT up to maxTokenAge after iat", async () => {
        await roundTrip({ iat: NOW - 60 }, { now: NOW, maxTokenAge: 60 });
      });

      it("should throw for a JWT more than maxTokenAge after iat", async () => {
        await rejectsWith(
          () => roundTrip({ iat: NOW - 61 }, { now: NOW, maxTokenAge: 60 }),
          'the JWT is older than maxTokenAge ("iat")',
        );
      });

      it("should throw for a JWT which has no iat", async () => {
        await rejectsWith(
          () => roundTrip({ exp: NOW + 60 }, { now: NOW, maxTokenAge: 60 }),
          '"iat" must be present',
        );
      });

      it("should allow clockTolerance", async () => {
        const opts = { now: NOW, maxTokenAge: 60, clockTolerance: 5 };
        await roundTrip({ iat: NOW - 65 }, opts);
        await rejectsWith(
          () => roundTrip({ iat: NOW - 66 }, opts),
          'the JWT is older than maxTokenAge ("iat")',
        );
      });
    });

    describe("requiredClaims", () => {
      it("should take a JWT which has the claims", async () => {
        await roundTrip(CLAIMS, {
          ...OPTS,
          requiredClaims: ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"],
        });
        await roundTrip({ cnf: { jkt: "x" } }, { requiredClaims: ["cnf"] });
        await roundTrip({}, { requiredClaims: [] });
      });

      it("should throw for a JWT which does not have one", async () => {
        await rejectsWith(
          () =>
            roundTrip({ iat: NOW }, {
              now: NOW,
              requiredClaims: ["iat", "exp"],
            }),
          '"exp" must be present',
        );
        await rejectsWith(
          () => roundTrip({ iat: NOW }, { now: NOW, requiredClaims: ["jti"] }),
          '"jti" must be present',
        );
      });

      it("should throw for one of a polluted Object.prototype only", async () => {
        const proto = Object.prototype as Record<string, unknown>;
        proto.jti = "x";
        try {
          await rejectsWith(
            () => roundTrip({}, { requiredClaims: ["jti"] }),
            '"jti" must be present',
          );
        } finally {
          delete proto.jti;
        }
      });

      it("should take null as a claim which is present", async () => {
        await roundTrip({ x: null }, { requiredClaims: ["x"] });
      });
    });

    describe("iss and sub", () => {
      it("should throw for one which is not the option", async () => {
        await rejectsWith(
          () => roundTrip({ iss: "a" }, { issuer: "b" }),
          '"iss" must be "b"',
        );
        await rejectsWith(
          () => roundTrip({ sub: "a" }, { subject: "A" }),
          '"sub" must be "A"',
        );
      });

      it("should throw for one which is not present", async () => {
        await rejectsWith(
          () => roundTrip({}, { issuer: "b" }),
          '"iss" must be "b"',
        );
        await rejectsWith(
          () => roundTrip({}, { subject: "a" }),
          '"sub" must be "a"',
        );
      });

      it("should not check one without the option", async () => {
        await roundTrip({ iss: "a", sub: "b" }, {});
      });
    });

    describe("aud", () => {
      it("should take a JWT for the audience", async () => {
        for (const aud of ["a", ["a"], ["b", "a"]]) {
          await roundTrip({ aud }, { audience: "a" });
        }
      });

      it("should throw for a JWT for another audience", async () => {
        for (const aud of ["b", "A", [], ["b", "c"]]) {
          await rejectsWith(
            () => roundTrip({ aud }, { audience: "a" }),
            '"aud" must have "a"',
          );
        }
      });

      it("should throw for a JWT which has no aud if audience is given", async () => {
        await rejectsWith(
          () => roundTrip({}, { audience: "a" }),
          '"aud" must have "a"',
        );
      });

      it("should throw for a JWT which has aud if audience is not given", async () => {
        for (const aud of ["a", ["a"], []]) {
          await rejectsWith(
            () => roundTrip({ aud }, {}),
            'audience must be given for a JWT which has "aud"',
          );
        }
      });
    });

    it("should throw JoseError, and nothing else", async () => {
      const e = await assertRejects(() =>
        verifyJwt(verifier, "a.b.c", { now: NOW })
      );
      assertInstanceOf(e, JoseError);
    });
  });
});
