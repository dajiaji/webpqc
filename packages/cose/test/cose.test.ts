import { assertEquals, assertRejects, assertThrows } from "@std/assert";
import {
  calculateCoseKeyThumbprint,
  checkCoseKeyUsage,
  CoseError,
  type CoseHeader,
  decodeCoseSign1Header,
  decodeCwtHeader,
  exportPrivateCoseKey,
  exportPublicCoseKey,
  importKeyPairCoseKey,
  importPrivateCoseKey,
  importPublicCoseKey,
  ML_DSA_44,
  ML_DSA_65,
  signCoseSign1,
  signCwt,
  verifyCoseSign1,
  verifyCwt,
} from "../mod.ts";
import { decode, encode, fields, withKeyFields } from "../src/cbor.ts";

const alg = ML_DSA_44;
const pk = new Uint8Array(alg.pubSize);
const sk = new Uint8Array(alg.privSize);
const data = Uint8Array.of(1, 2, 3);
const aad = Uint8Array.of(4, 5);
const sig = new Uint8Array(alg.sigSize);

// Record the exact bytes passed across the signer interface. Real signatures
// are exercised separately with the RFC and I-D examples.
function recorder() {
  let recorded: Uint8Array;
  return {
    alg: alg.alg,
    sign(input: Uint8Array) {
      recorded = input;
      return sig;
    },
    verify(s: Uint8Array, m: Uint8Array) {
      return s.every((b) => b === 0) && m.length === recorded.length &&
        m.every((b, i) => b === recorded[i]);
    },
    input: () => recorded,
  };
}

Deno.test("AKP uses integer labels, binary keys and restricted operations", async () => {
  const pub = exportPublicCoseKey(alg, pk, { kid: data, keyOps: [2] });
  const priv = exportPrivateCoseKey(alg, pk, sk, { keyOps: [1] });
  assertEquals(
    fields(pub),
    new Map<number, number | Uint8Array | number[]>([
      [1, 7],
      [2, data],
      [3, -48],
      [4, [2]],
      [-1, pk],
    ]),
  );
  assertEquals(importPublicCoseKey(alg, pub), pk);
  assertEquals(importPrivateCoseKey(alg, priv), sk);
  checkCoseKeyUsage(priv, "sign");
  assertThrows(() => checkCoseKeyUsage(priv, "verify"), CoseError);
  assertThrows(() => importPublicCoseKey(alg, priv), CoseError);
  assertThrows(() => importPrivateCoseKey(alg, pub), CoseError);
  assertThrows(() => importPrivateCoseKey(ML_DSA_65, priv), CoseError);
  assertThrows(() => exportPrivateCoseKey(alg, pk, pk), CoseError);
  assertThrows(() => exportPublicCoseKey(alg, pk, { keyOps: [1] }), CoseError);
  assertThrows(
    () => exportPublicCoseKey(alg, pk, { keyOps: [2, 2] }),
    CoseError,
  );
  assertThrows(
    () => importPublicCoseKey(alg, encode(fields(pub).set(1, 5))),
    CoseError,
  );
  const mismatch = pk.slice();
  mismatch[0] = 1;
  await assertRejects(
    () => importKeyPairCoseKey(alg, priv, (copy) => [mismatch, copy]),
    CoseError,
  );
  assertEquals(
    (await calculateCoseKeyThumbprint(alg, pk, { hash: "SHA-384" })).length,
    48,
  );
});

Deno.test("key snapshots and derivation buffers are wiped on success and failure", async () => {
  const secret = sk.slice().fill(7);
  const key = exportPrivateCoseKey(alg, pk, secret);
  for (const fail of [false, true]) {
    let view: Uint8Array | undefined;
    const read = () =>
      withKeyFields(key, (map) => {
        view = map.get(-2) as Uint8Array;
        assertEquals(view, secret);
        if (fail) throw new Error("reject");
      });
    if (fail) assertThrows(read, Error, "reject");
    else read();
    assertEquals(view, sk);
  }
  const derived = secret.slice();
  const pair = await importKeyPairCoseKey(alg, key, () => [pk, derived]);
  assertEquals(pair, [pk, secret]);
  assertEquals(derived, sk);
  for (
    const bad of [null, undefined, {}, [], [pk, {}], [pk, "bad"], [
      null,
      secret.slice(),
    ]]
  ) {
    await assertRejects(
      () => importKeyPairCoseKey(alg, key, () => bad as never),
      CoseError,
    );
  }
  let copy: Uint8Array | undefined;
  await assertRejects(
    () =>
      importKeyPairCoseKey(alg, key, (tmp) => {
        copy = tmp;
        throw new RangeError("callback failed");
      }),
    RangeError,
    "callback failed",
  );
  assertEquals(copy, sk);
  assertEquals(importPrivateCoseKey(alg, key), secret);
});

Deno.test("Sig_structure, tagged, detached, AAD and unverified headers", async () => {
  const signer = recorder();
  const message = await signCoseSign1(signer, data, {
    detached: true,
    externalAad: aad,
    unprotectedHeader: new Map([[4, data]]),
  });
  assertEquals(message[0], 0xd2);
  assertEquals(decodeCoseSign1Header(message).unprotectedHeader.get(4), data);
  assertEquals(
    signer.input(),
    Uint8Array.of(
      0x84,
      0x6a,
      ...new TextEncoder().encode("Signature1"),
      0x44,
      0xa1,
      1,
      0x38,
      47,
      0x42,
      ...aad,
      0x43,
      ...data,
    ),
  );
  const options = { externalAad: aad, detachedPayload: data };
  assertEquals(
    (await verifyCoseSign1(signer, message.slice(1), options)).payload,
    data,
  );
  for (
    const opts of [{}, { detachedPayload: data }, {
      ...options,
      detachedPayload: aad,
    }]
  ) {
    await assertRejects(
      () => verifyCoseSign1(signer, message, opts),
      CoseError,
    );
  }
  const embedded = await signCoseSign1(signer, data);
  await assertRejects(
    () => verifyCoseSign1(signer, embedded, options),
    CoseError,
  );
  embedded[embedded.length - 1] ^= 1;
  await assertRejects(() => verifyCoseSign1(signer, embedded), CoseError);
});

Deno.test("preserve protected bstr, reject algorithm substitution and ambiguous headers", async () => {
  const signer = recorder();
  const p = Uint8Array.of(0xa1, 0x18, 1, 0x38, 47);
  signer.sign(encode(["Signature1", p, new Uint8Array(), data]));
  const message = encode([p, new Map(), data, sig]);
  await verifyCoseSign1(signer, message);
  await assertRejects(
    () => verifyCoseSign1({ ...signer, alg: ML_DSA_65.alg }, message),
    CoseError,
  );
  await assertRejects(
    () => signCoseSign1({ ...signer, alg: "ES256" }, data),
    CoseError,
  );
  const headers: CoseHeader[] = [
    new Map([[1, -49]]),
    new Map([[2, [99]]]),
    new Map([[4, "kid"]]),
    new Map([[2, [2]]]),
  ];
  for (const h of headers) {
    const input = encode([encode(h), new Map(), data, sig]);
    await assertRejects(() => verifyCoseSign1(signer, input), CoseError);
    await assertRejects(
      () => signCoseSign1(signer, data, { protectedHeader: h }),
      CoseError,
    );
  }
  for (
    const input of [
      encode([p, new Map([[1, -48]]), data, sig]),
      encode([p, new Map(), data, sig], [17]),
      encode([p, new Map(), data, data]),
      encode([
        Uint8Array.of(0xa2, 1, 0x38, 47, 1, 0x38, 47),
        new Map(),
        data,
        sig,
      ]),
      encode([p, new Map(), data]),
    ]
  ) await assertRejects(() => verifyCoseSign1(signer, input), CoseError);
});

Deno.test("CWT registered claims, dates, extensions, and tag 61", async () => {
  const signer = recorder();
  const claims = {
    iss: "issuer",
    sub: "alice",
    aud: ["a", "b"],
    exp: 30.5,
    nbf: 10,
    iat: 9,
    cti: data,
    extra: new Map([[-777, true]]),
  };
  const token = await signCwt(signer, claims, { tagged: true });
  assertEquals(token.slice(0, 3), Uint8Array.of(0xd8, 61, 0xd2));
  const opts = {
    now: 20,
    audience: "b",
    subject: "alice",
    issuer: "issuer",
    requiredClaims: ["exp", 7, -777],
  };
  const result = await verifyCwt(signer, token, opts);
  assertEquals({ ...result.claims }, claims);
  await verifyCwt(signer, token.slice(2), opts);
  await verifyCwt(signer, token.slice(3), opts);
  await verifyCwt(signer, token, { ...opts, now: 31, clockTolerance: 1 });
  for (
    const invalid of [
      { now: 30.5 },
      { now: 9 },
      { now: NaN },
      { audience: undefined },
      { audience: "c" },
      { issuer: "wrong" },
      { subject: "wrong" },
      { requiredClaims: ["missing"] },
      { maxTokenAge: 10 },
      { clockTolerance: -1 },
    ]
  ) {
    await assertRejects(
      () => verifyCwt(signer, token, { ...opts, ...invalid }),
      CoseError,
    );
  }
  await assertRejects(
    () => signCwt(signer, { extra: new Map([[1, "spoof"]]) }),
    CoseError,
  );
  const bad = await signCoseSign1(signer, encode(new Map([[4, "expired"]])), {
    protectedHeader: new Map([[16, 61]]),
  });
  await assertRejects(() => verifyCwt(signer, bad), CoseError, "invalid exp");
  bad[bad.length - 1] = 1;
  await assertRejects(
    () => verifyCwt(signer, bad),
    CoseError,
    "invalid signature",
  );
});

Deno.test("protected typ distinguishes CWT from generic COSE_Sign1", async () => {
  const signer = recorder();
  const header: CoseHeader = new Map([[4, data]]);
  for (const tagged of [true, false]) {
    const token = await signCwt(signer, { sub: "alice" }, {
      tagged,
      protectedHeader: header,
    });
    assertEquals(header.has(16), false);
    const decoded = decodeCwtHeader(token);
    assertEquals(decoded.protectedHeader.get(16), 61);
    assertEquals(decoded.protectedHeader.get(4), data);
    if (tagged) assertThrows(() => decodeCoseSign1Header(token), CoseError);
    const bare = tagged ? token.slice(2) : token;
    await verifyCoseSign1(signer, bare);
    await verifyCoseSign1(signer, bare, { typ: 61 });
    await assertRejects(
      () => verifyCoseSign1(signer, bare, { typ: "application/example+cbor" }),
      CoseError,
    );
  }
  const text = await signCwt(signer, {}, {
    protectedHeader: new Map([[16, "application/cwt"]]),
  });
  assertEquals(
    (await verifyCwt(signer, text)).protectedHeader.get(16),
    "application/cwt",
  );
  const payload = encode(new Map([[2, "admin"]]));
  const other = "application/other";
  const legacy = await signCoseSign1(signer, payload, {
    protectedHeader: new Map([[3, other]]),
  });
  await assertRejects(() => verifyCwt(signer, legacy), CoseError, "typ");
  await assertRejects(
    () => verifyCwt(signer, legacy, Object.create({ allowMissingTyp: true })),
    CoseError,
  );
  await assertRejects(
    () => verifyCwt(signer, legacy, { allowMissingTyp: 1 as never }),
    CoseError,
  );
  await assertRejects(
    () => verifyCoseSign1(signer, legacy, { typ: other }),
    CoseError,
  );
  assertEquals(
    (await verifyCwt(signer, legacy, { allowMissingTyp: true })).claims.sub,
    "admin",
  );
  const wrong = new Map([[16, other]]);
  await assertRejects(
    () => signCwt(signer, {}, { protectedHeader: wrong }),
    CoseError,
  );
  const message = await signCoseSign1(signer, payload, {
    protectedHeader: wrong,
  });
  await verifyCoseSign1(signer, message, { typ: other });
  await assertRejects(
    () => verifyCwt(signer, message, { allowMissingTyp: true }),
    CoseError,
    "typ",
  );
  const unprotectedHeader = new Map([[16, 61]]);
  await assertRejects(
    () => signCoseSign1(signer, data, { unprotectedHeader }),
    CoseError,
  );
  await assertRejects(
    () => signCwt(signer, {}, { unprotectedHeader }),
    CoseError,
  );
  const forged = encode([
    encode(new Map([[1, alg.id]])),
    unprotectedHeader,
    payload,
    sig,
  ], [18]);
  assertThrows(
    () => decodeCwtHeader(forged),
    CoseError,
    "typ must be protected",
  );
  await assertRejects(
    () => verifyCoseSign1(signer, forged),
    CoseError,
    "typ must be protected",
  );
  await assertRejects(
    () => verifyCwt(signer, forged, { allowMissingTyp: true }),
    CoseError,
    "typ must be protected",
  );
});

Deno.test("CWT accepts finite half and single precision NumericDates", async () => {
  const signer = recorder();
  for (
    const [raw, expected] of [
      [[0xf9, 0x3e, 0], 1.5],
      [[0xf9, 0, 1], 2 ** -24],
      [[0xf9, 0xc0, 0], -2],
      [[0xfa, 0x40, 0x50, 0, 0], 3.25],
      [[0xf9, 0x7c, 0], null],
      [[0xf9, 0x7e, 0], null],
      [[0xfa, 0xff, 0x80, 0, 0], null],
      [[0xfa, 0x7f, 0xc0, 0, 0], null],
    ] as const
  ) {
    const token = await signCoseSign1(signer, Uint8Array.of(0xa1, 6, ...raw), {
      protectedHeader: new Map([[16, 61]]),
    });
    if (expected === null) {
      await assertRejects(
        () => verifyCwt(signer, token),
        CoseError,
        "nonfinite",
      );
    } else assertEquals((await verifyCwt(signer, token)).claims.iat, expected);
  }
});

Deno.test("CBOR boundaries, UTF-8, duplicates, lengths, nesting and trailing bytes", () => {
  for (
    const n of [
      23,
      24,
      255,
      256,
      65535,
      65536,
      2 ** 32,
      Number.MAX_SAFE_INTEGER,
    ]
  ) {
    assertEquals(decode(encode([n, -n])), [n, -n]);
  }
  assertEquals(decode(encode("\ufeff日本語")), "\ufeff日本語");
  for (
    const input of [
      [],
      [0x61, 0xff],
      [0x18],
      [0x40, 0],
      [0x5a, 255, 255, 255, 255],
      [0xa2, 1, 1, 0x18, 1, 2],
      [0x9f, 0xff],
      [0xa1, 0x40, 1],
      [0x1b, 255, 255, 255, 255, 255, 255, 255, 255],
      [...Array(34).fill(0x81), 1],
    ]
  ) {
    assertThrows(() => decode(Uint8Array.from(input)), CoseError);
  }
});
