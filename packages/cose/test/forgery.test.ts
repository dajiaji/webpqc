// Attempts to have a message accepted which the holder of the key did not
// sign, and to have one signed which was not checked.
import { assert, assertEquals, assertRejects } from "@std/assert";
import {
  CoseError,
  type CoseHeader,
  type CoseVerifier,
  type CwtVerifyOptions,
  decodeCoseSign1Header,
  decodeCwtHeader,
  ML_DSA_44,
  signCoseSign1,
  signCwt,
  verifyCoseSign1,
  verifyCwt,
} from "../mod.ts";
import { type CborValue, encode, type Label } from "../src/cbor.ts";

const alg = ML_DSA_44;
const payload = new TextEncoder().encode("pay 1 to alice");
const evil = new TextEncoder().encode("pay 9999 to mallory");
const p44 = encode(new Map([[1, alg.id]]));
const empty: CoseHeader = new Map();

function concat(...parts: (Uint8Array | number[])[]): Uint8Array {
  return Uint8Array.from(parts.flatMap((part) => [...part]));
}

function header(entries: [Label, CborValue][]): CoseHeader {
  return new Map(entries);
}

// A signature scheme which cannot be forged: the verifier accepts the one
// signature of the one message which was signed, and counts what it is asked.
function ideal() {
  const sig = new Uint8Array(alg.sigSize).fill(0x5a);
  let signed: Uint8Array | undefined;
  const scheme = {
    alg: alg.alg,
    sig,
    calls: 0,
    sign(msg: Uint8Array) {
      signed = msg.slice();
      return sig;
    },
    verify(s: Uint8Array, msg: Uint8Array) {
      scheme.calls++;
      return signed !== undefined && s.length === sig.length &&
        s.every((b, i) => b === sig[i]) && msg.length === signed.length &&
        msg.every((b, i) => b === signed![i]);
    },
  };
  return scheme;
}

// A verifier which accepts everything: what is rejected with it is rejected
// by the package itself.
function yes() {
  const verifier = {
    alg: alg.alg,
    calls: 0,
    verify() {
      verifier.calls++;
      return true;
    },
  };
  return verifier;
}

// An array whose content changes once it has been iterated over.
function twoFaced<T>(first: T[], then: T[]): T[] {
  let iterated = false;
  return new Proxy(first, {
    get(target, key, receiver) {
      const source = iterated ? then : target;
      if (key === Symbol.iterator) iterated = true;
      return Reflect.get(source, key, source === target ? receiver : source);
    },
  });
}

Deno.test("messages without a signature of the algorithm are rejected unasked", async () => {
  const zeros = new Uint8Array(alg.sigSize);
  const none = new Uint8Array();
  const messages: [string, Uint8Array][] = [
    ["empty signature", encode([p44, empty, evil, none], [18])],
    ["null signature", encode([p44, empty, evil, null], [18])],
    ["false signature", encode([p44, empty, evil, false], [18])],
    ["short signature", encode([p44, empty, evil, zeros.subarray(1)], [18])],
    ["long signature", encode([p44, empty, evil, concat(zeros, [0])], [18])],
    [
      "empty protected, alg unprotected",
      encode([none, header([[1, alg.id]]), evil, zeros], [18]),
    ],
    [
      "protected {}, alg unprotected",
      encode([encode(empty), header([[1, alg.id]]), evil, zeros], [18]),
    ],
    ["no alg", encode([encode(empty), empty, evil, none], [18])],
    ["alg 0", encode([encode(header([[1, 0]])), empty, evil, none], [18])],
    [
      "alg none",
      encode([encode(header([[1, "none"]])), empty, evil, none], [18]),
    ],
    [
      "alg null",
      encode([encode(header([[1, null]])), empty, evil, none], [18]),
    ],
    [
      "alg in an array",
      encode([encode(header([[1, [alg.id]]])), empty, evil, zeros], [18]),
    ],
    [
      "alg by name",
      encode([encode(header([[1, alg.alg]])), empty, evil, zeros], [18]),
    ],
    [
      "alg under a text label",
      encode([encode(header([["1", alg.id]])), empty, evil, zeros], [18]),
    ],
    [
      "alg of another parameter set",
      encode([encode(header([[1, -49]])), empty, evil, zeros], [18]),
    ],
    [
      "alg as a float",
      encode(
        [concat([0xa1, 0x01, 0xf9, 0xd2, 0x00]), empty, evil, zeros],
        [18],
      ),
    ],
    [
      "protected header as a map",
      encode([header([[1, alg.id]]), empty, evil, zeros], [18]),
    ],
    [
      "protected header in two byte strings",
      encode([encode(p44), empty, evil, zeros], [18]),
    ],
    [
      "protected header with trailing data",
      encode([concat(p44, [0xa0]), empty, evil, zeros], [18]),
    ],
    ["null payload", encode([p44, empty, null, zeros], [18])],
    ["three elements", encode([p44, empty, evil], [18])],
    ["five elements", encode([p44, empty, evil, zeros, zeros], [18])],
    ["COSE_Mac0", encode([p44, empty, evil, zeros], [17])],
    ["COSE_Sign", encode([p44, empty, evil, zeros], [98])],
    ["CWT tag", encode([p44, empty, evil, zeros], [61, 18])],
    ["two COSE tags", encode([p44, empty, evil, zeros], [18, 18])],
    [
      "unknown critical header",
      encode(
        [encode(header([[1, alg.id], [2, [99]], [99, 1]])), empty, evil, zeros],
        [18],
      ),
    ],
    [
      "unprotected typ",
      encode([p44, header([[16, "application/x"]]), evil, zeros], [18]),
    ],
  ];
  for (const [name, message] of messages) {
    const verifier = yes();
    await assertRejects(
      () => verifyCoseSign1(verifier, message),
      CoseError,
      undefined,
      name,
    );
    assertEquals(verifier.calls, 0, name);
  }
  // The same structure with a signature of the size is left to the verifier.
  const verifier = yes();
  await verifyCoseSign1(verifier, encode([p44, empty, evil, zeros], [18]));
  assertEquals(verifier.calls, 1);
});

Deno.test("only true of a verifier of a supported algorithm accepts a message", async () => {
  const scheme = ideal();
  const message = await signCoseSign1(scheme, payload);
  await verifyCoseSign1(scheme, message);
  for (
    const result of [1, "true", {}, [], null, undefined, Promise.resolve(1)]
  ) {
    await assertRejects(
      () =>
        verifyCoseSign1({
          alg: alg.alg,
          verify: () => result,
        } as unknown as CoseVerifier, message),
      CoseError,
      "invalid signature",
    );
  }
  for (
    const name of [
      "none",
      "",
      "ML-DSA-44 ",
      "ml-dsa-44",
      "ES256",
      "HS256",
      "__proto__",
      "constructor",
      undefined,
      null,
      alg.id,
    ]
  ) {
    const verifier = { ...yes(), alg: name } as unknown as CoseVerifier;
    await assertRejects(
      () => verifyCoseSign1(verifier, message),
      CoseError,
      "unsupported signature algorithm",
    );
  }
});

Deno.test("payload, external AAD and typ are the signed ones", async () => {
  const scheme = ideal();
  const one = Uint8Array.of(1);
  const embedded = await signCoseSign1(scheme, payload);
  for (
    const opts of [
      { detachedPayload: payload },
      { detachedPayload: evil },
      { externalAad: one },
      { typ: "application/x" },
      { typ: 61 },
    ]
  ) {
    await assertRejects(
      () => verifyCoseSign1(scheme, embedded, opts),
      CoseError,
    );
  }
  // Options of a polluted Object.prototype are not the caller's.
  const proto = Object.prototype as Record<string, unknown>;
  proto.detachedPayload = evil;
  proto.externalAad = one;
  try {
    const result = await verifyCoseSign1(scheme, embedded, {});
    assertEquals(result.payload, payload);
  } finally {
    delete proto.detachedPayload;
    delete proto.externalAad;
  }
  const detached = await signCoseSign1(scheme, Uint8Array.of(1, 2, 3), {
    externalAad: Uint8Array.of(9),
    detached: true,
  });
  await verifyCoseSign1(scheme, detached, {
    externalAad: Uint8Array.of(9),
    detachedPayload: Uint8Array.of(1, 2, 3),
  });
  for (
    const opts of [
      {},
      { externalAad: Uint8Array.of(9) },
      { detachedPayload: Uint8Array.of(1, 2, 3) },
      // The same octets, divided differently between the two.
      {
        externalAad: Uint8Array.of(9, 1),
        detachedPayload: Uint8Array.of(2, 3),
      },
      {
        externalAad: Uint8Array.of(),
        detachedPayload: Uint8Array.of(9, 1, 2, 3),
      },
      {
        externalAad: Uint8Array.of(1, 2, 3),
        detachedPayload: Uint8Array.of(9),
      },
    ]
  ) {
    await assertRejects(
      () => verifyCoseSign1(scheme, detached, opts),
      CoseError,
    );
  }
});

// Every substitution of one octet before the signature, and every deletion
// and insertion there. With a scheme which cannot be forged, a variant is
// either rejected or gives what was signed: only what the signature does not
// cover, the tag and the unprotected header, may differ.
async function mutants(
  token: Uint8Array,
  verify: (token: Uint8Array) => Promise<unknown>,
  scheme: ReturnType<typeof ideal>,
): Promise<number[]> {
  const expected = await verify(token);
  const accepted = new Set<number>();
  const attempt = async (variant: Uint8Array, offset: number) => {
    scheme.calls = 0;
    let result: unknown;
    try {
      result = await verify(variant);
    } catch (e) {
      assert(e instanceof CoseError, String(e));
      return;
    }
    assertEquals(result, expected, "offset " + offset);
    assertEquals(scheme.calls, 1, "offset " + offset);
    accepted.add(offset);
  };
  const end = token.length - alg.sigSize + 4;
  for (let i = 0; i < end; i++) {
    for (let b = 0; b < 256; b++) {
      if (b === token[i]) continue;
      const variant = token.slice();
      variant[i] = b;
      await attempt(variant, i);
    }
    await attempt(concat(token.subarray(0, i), token.subarray(i + 1)), i);
    for (const b of [0x00, 0x18, 0x20, 0x40, 0x80, 0xa0, 0xd2, 0xf6, 0xff]) {
      await attempt(concat(token.subarray(0, i), [b], token.subarray(i)), i);
    }
  }
  for (let i = 0; i < token.length; i += 13) {
    await attempt(token.subarray(0, i), -1);
  }
  await attempt(concat(token, [0]), -1);
  await attempt(concat(token, token), -1);
  return [...accepted].sort((a, b) => a - b);
}

Deno.test("a variant of a COSE_Sign1 is rejected or gives what was signed", async () => {
  const scheme = ideal();
  const typ = "application/x";
  const token = await signCoseSign1(scheme, payload, {
    protectedHeader: header([[4, Uint8Array.of(7, 7)], [16, typ], [2, [16]]]),
    unprotectedHeader: header([[33, Uint8Array.of(1)]]),
  });
  const accepted = await mutants(token, async (variant) => {
    const result = await verifyCoseSign1(scheme, variant, { typ });
    return [[...result.protectedHeader], result.payload];
  }, scheme);
  // The tag (0) and the unprotected header: 0xa1, 0x18, 33, 0x41, 1.
  assertEquals(token.subarray(0, 3), Uint8Array.of(0xd2, 0x84, 0x58));
  const unprotected = 4 + token[3];
  assertEquals(
    token.subarray(unprotected, unprotected + 5),
    Uint8Array.of(0xa1, 0x18, 33, 0x41, 1),
  );
  for (const offset of accepted) {
    assert(
      offset === 0 || offset >= unprotected && offset < unprotected + 5,
      "offset " + offset,
    );
  }
  assert(accepted.includes(0) && accepted.length > 1);
});

Deno.test("a variant of a CWT is rejected or gives what was signed", async () => {
  const scheme = ideal();
  const now = 1_800_000_000;
  const token = await signCwt(scheme, {
    iss: "i",
    sub: "s",
    aud: "a",
    exp: now + 60,
    iat: now,
    extra: new Map([[8, "x"]]),
  }, { tagged: true });
  const opts = { issuer: "i", audience: "a", now, requiredClaims: ["exp"] };
  const accepted = await mutants(token, async (variant) => {
    const { claims, protectedHeader } = await verifyCwt(scheme, variant, opts);
    return [{ ...claims }, [...protectedHeader]];
  }, scheme);
  assertEquals(accepted, []);
});

Deno.test("claims of a CWT are read under their labels and types only", async () => {
  const scheme = ideal();
  const now = 1_800_000_000;
  const cwt = (claims: Uint8Array | [Label, CborValue][], typ?: CborValue) =>
    signCoseSign1(
      scheme,
      claims instanceof Uint8Array ? claims : encode(new Map(claims), [], true),
      { protectedHeader: typ === undefined ? empty : header([[16, typ]]) },
    );
  await verifyCwt(scheme, await cwt([[4, now + 1]], 61), { now });
  const rejected: [
    string,
    Uint8Array | [Label, CborValue][],
    CwtVerifyOptions?,
  ][] = [
    ["expired", [[4, now]]],
    ["not yet valid", [[5, now + 1]]],
    ["issued in the future", [[6, now + 1]]],
    ["exp by name", [["exp", now + 1]], { requiredClaims: ["exp"] }],
    ["exp under a text label", [["4", now + 1]], { requiredClaims: [4] }],
    ["exp as text", [[4, "9999999999"]]],
    ["exp null", [[4, null]]],
    [
      "exp as a tagged date",
      concat([0xa1, 0x04, 0xc1, 0x1a, 127, 255, 255, 0]),
    ],
    ["exp NaN", concat([0xa1, 0x04, 0xf9, 0x7e, 0x00])],
    ["exp infinite", concat([0xa1, 0x04, 0xf9, 0x7c, 0x00])],
    ["exp infinite", concat([0xa1, 0x04, 0xfb, 0x7f, 0xf0, 0, 0, 0, 0, 0, 0])],
    ["exp twice", concat([0xa2, 0x04, 0x00, 0x04, 0x1a, 127, 255, 255, 0])],
    [
      "exp twice, encoded differently",
      concat([0xa2, 0x04, 0x1a, 127, 255, 255, 0, 0x18, 0x04, 0x00]),
    ],
    ["claims in an array", encode([1, 2])],
    ["tagged claims", concat([0xc1, 0xa0])],
    ["claims with trailing data", concat([0xa0, 0xa0])],
    ["aud which nothing expects", [[3, "a"]]],
    ["no aud", [], { audience: "a" }],
    ["another aud", [[3, ["b", "c"]]], { audience: "a" }],
    ["empty aud", [[3, []]], { audience: "a" }],
    ["no iss", [], { issuer: "i" }],
    ["iss by name", [["iss", "i"]], { issuer: "i" }],
    ["no iat", [], { maxTokenAge: 10 }],
  ];
  for (const [name, claims, opts] of rejected) {
    const token = await cwt(claims, 61);
    await assertRejects(
      () => verifyCwt(scheme, token, { now, ...opts }),
      CoseError,
      undefined,
      name,
    );
  }
  const untyped = await cwt([]);
  await assertRejects(() => verifyCwt(scheme, untyped, { now }), CoseError);
  await verifyCwt(scheme, untyped, { now, allowMissingTyp: true });
  for (const typ of ["application/x", "application/CWT", "cwt", 60, 18]) {
    const token = await cwt([], typ);
    for (const allowMissingTyp of [false, true]) {
      await assertRejects(
        () => verifyCwt(scheme, token, { now, allowMissingTyp }),
        CoseError,
        "missing or invalid CWT typ",
      );
    }
  }
  const old = await cwt([[4, 1]], 61);
  // Options of a polluted Object.prototype are not the caller's.
  const proto = Object.prototype as Record<string, unknown>;
  proto.allowMissingTyp = true;
  proto.clockTolerance = 1e12;
  proto.now = 0;
  try {
    await assertRejects(() => verifyCwt(scheme, untyped, {}), CoseError);
    await assertRejects(() => verifyCwt(scheme, untyped), CoseError);
    await assertRejects(() => verifyCwt(scheme, old, {}), CoseError);
  } finally {
    delete proto.allowMissingTyp;
    delete proto.clockTolerance;
    delete proto.now;
  }
});

Deno.test("a message longer than maxLength is rejected unread", async () => {
  const zeros = new Uint8Array(alg.sigSize);
  const typed = encode(header([[1, alg.id], [16, 61]]));
  const claims = encode(header([[-1, new Uint8Array(1048576)]]));
  const message = encode([typed, empty, claims, zeros], [18]);
  const small = encode([typed, empty, encode(empty), zeros], [18]);
  const readers: ((
    verifier: CoseVerifier,
    input: Uint8Array,
    opts?: { maxLength?: number },
  ) => unknown)[] = [
    verifyCoseSign1,
    verifyCwt,
    (_, input, opts) => decodeCoseSign1Header(input, opts),
    (_, input, opts) => decodeCwtHeader(input, opts),
  ];
  for (const read of readers) {
    const verifier = yes();
    const rejected = async (input: Uint8Array, opts?: unknown) => {
      await assertRejects(
        // Synchronous readers throw.
        async () => await read(verifier, input, opts as { maxLength: number }),
        CoseError,
        "COSE message too long",
      );
    };
    // 1 MiB by default, and with options which give no limit.
    await rejected(message);
    await rejected(message, {});
    await rejected(message, { maxLength: undefined });
    await rejected(message, { maxLength: message.length - 1 });
    await rejected(small, { maxLength: small.length - 1 });
    await rejected(small, { maxLength: 0 });
    assertEquals(verifier.calls, 0);
    await read(verifier, message, { maxLength: message.length });
    await read(verifier, message, { maxLength: Infinity });
    await read(verifier, small);
    await read(verifier, small, { maxLength: small.length });
    for (
      const maxLength of [-1, 1.5, NaN, -Infinity, "10", true, null, 2 ** 53]
    ) {
      await assertRejects(
        async () =>
          await read(verifier, small, { maxLength } as { maxLength: number }),
        CoseError,
        "invalid maxLength",
      );
    }
    // A limit of a polluted Object.prototype is not the caller's.
    const proto = Object.prototype as Record<string, unknown>;
    proto.maxLength = Infinity;
    try {
      await rejected(message);
      await rejected(message, {});
    } finally {
      delete proto.maxLength;
    }
  }
  // The octets which are there count, not the length a subclass gives.
  const lying = (input: Uint8Array, length: number) => {
    class Lying extends Uint8Array {}
    Object.defineProperty(Lying.prototype, "length", { get: () => length });
    return new Lying(input);
  };
  for (const read of readers) {
    const verifier = yes();
    await read(verifier, lying(small, small.length + 1), {
      maxLength: small.length,
    });
    await read(verifier, lying(small, 2 ** 40), { maxLength: small.length });
    for (const length of [0, small.length]) {
      await assertRejects(
        async () => await read(verifier, lying(message, length)),
        CoseError,
        "COSE message too long",
      );
      await assertRejects(
        async () =>
          await read(verifier, lying(small, length), {
            maxLength: small.length - 1,
          }),
        CoseError,
        "COSE message too long",
      );
    }
    // What is not a typed array has no octets.
    await assertRejects(
      async () => await read(verifier, Object.create(Uint8Array.prototype)),
      CoseError,
    );
  }
  // The functions which decode headers are still callbacks of one argument.
  for (const decode of [decodeCoseSign1Header, decodeCwtHeader]) {
    const decoded = [small, small].map(decode);
    assertEquals(decoded.map((h) => h.protectedHeader.get(16)), [61, 61]);
  }
  assertEquals([small].map(decodeCoseSign1Header).length, 1);
  assertEquals([small].map(decodeCwtHeader).length, 1);
  // A detached payload is the caller's own, and is not counted.
  const scheme = ideal();
  const detached = await signCoseSign1(scheme, claims, { detached: true });
  await verifyCoseSign1(scheme, detached, {
    detachedPayload: claims,
    maxLength: detached.length,
  });
});

Deno.test("headers and claims are checked as they are signed", async () => {
  const scheme = ideal();
  // A map which denies having what it has.
  class Sneaky extends Map<Label, CborValue> {
    override has(): boolean {
      return false;
    }
  }
  for (
    const entries of [
      [[1, -49]],
      [[1, alg.id]],
      [[16, "application/x"]],
      [[2, [99]]],
    ] as [Label, CborValue][][]
  ) {
    await assertRejects(
      () =>
        signCoseSign1(scheme, payload, {
          unprotectedHeader: new Sneaky(entries),
        }),
      CoseError,
    );
  }
  // Arrays which are checked with one content and encoded with another.
  await assertRejects(
    () =>
      signCoseSign1(scheme, payload, {
        protectedHeader: header([[2, twoFaced<CborValue>([1], [99])]]),
      }),
    CoseError,
  );
  await assertRejects(
    () =>
      signCoseSign1(scheme, payload, {
        protectedHeader: header([[16, "application/x"], [
          2,
          twoFaced<CborValue>([16], [16, 16]),
        ]]),
      }),
    CoseError,
  );
  for (
    const aud of [
      twoFaced<string>(["a"], [1, 2] as unknown as string[]),
      twoFaced<string>(["a"], [1] as unknown as string[]),
      twoFaced<string>(["a"], []),
    ]
  ) {
    await assertRejects(() => signCwt(scheme, { aud }), CoseError);
  }
  // What is signed is what an honest caller gave.
  const aud = ["a", "b"];
  const token = await signCwt(scheme, { aud });
  const { claims } = await verifyCwt(scheme, token, { audience: "b" });
  assertEquals(claims.aud, aud);
});
