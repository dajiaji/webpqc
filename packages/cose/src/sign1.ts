import { algorithm } from "./alg.ts";
import { decode, encode, type Fields, fields, isLabel } from "./cbor.ts";
import { bytes, check, own, size } from "./errors.ts";

/** A signer bound to a trusted algorithm, using the empty context. */
export interface CoseSigner {
  readonly alg: string;
  sign(msg: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** A verifier bound to a trusted algorithm and key. */
export interface CoseVerifier {
  readonly alg: string;
  verify(sig: Uint8Array, msg: Uint8Array): boolean | Promise<boolean>;
}

/** A COSE header map indexed by integer or text labels. */
export type CoseHeader = Fields;

/** The unprotected map is never authenticated by the signature. */
export interface CoseHeaders {
  protectedHeader: CoseHeader;
  unprotectedHeader: CoseHeader;
}

/** Options for signing. The algorithm is set in the protected map automatically. */
export interface CoseSign1SignOptions {
  protectedHeader?: CoseHeader;
  unprotectedHeader?: CoseHeader;
  externalAad?: Uint8Array;
  /** Include CBOR tag 18. Defaults to true. */
  tagged?: boolean;
  /** Send null in place of the payload. */
  detached?: boolean;
}

/** Options for reading a message which is not verified yet. */
export interface CoseDecodeOptions {
  /** The most octets the message may have. Defaults to 1,048,576 (1 MiB).
   * Pass Infinity for no limit.
   */
  maxLength?: number;
}

/** A detached message requires the exact original payload. */
export interface CoseSign1VerifyOptions extends CoseDecodeOptions {
  /** Require this exact protected RFC 9596 type (label 16). */
  typ?: number | string;
  externalAad?: Uint8Array;
  detachedPayload?: Uint8Array;
}

/** Authenticated payload and the two distinct header maps. */
export interface CoseSign1Result extends CoseHeaders {
  payload: Uint8Array;
}

function validate(p: Fields, u: Fields): void {
  check(Number.isSafeInteger(p.get(1)), "protected alg required");
  for (const label of p.keys()) check(!u.has(label), "duplicate COSE header");
  check(!u.has(2), "crit must be protected");
  check(!u.has(16), "typ must be protected");
  if (p.has(16)) {
    const typ = p.get(16);
    check(
      typeof typ === "string" && typ.length > 0 && typ.trim() === typ ||
        typeof typ === "number" && Number.isInteger(typ) && typ >= 0 &&
          typ <= 65535,
      "invalid typ",
    );
  }
  if (p.has(2)) {
    const crit = p.get(2);
    check(
      Array.isArray(crit) && crit.length > 0 && crit.every((k) =>
        isLabel(k) && (k === 1 || k === 3 || k === 4 || k === 16) && p.has(k)
      ) && new Set(crit).size === crit.length,
      "unsupported critical header",
    );
  }
  for (const map of [p, u]) {
    if (map.has(4)) bytes(map.get(4), "kid");
    if (map.has(3)) {
      const t = map.get(3);
      check(
        typeof t === "string" ||
          (typeof t === "number" && Number.isSafeInteger(t) && t >= 0 &&
            t <= 65535),
        "invalid content type",
      );
    }
  }
}

// RFC 9052 Section 4.4. External AAD is part of the signed message, distinct
// from the empty context used by ML-DSA and SLH-DSA.
function structure(
  protectedBytes: Uint8Array,
  payload: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  return encode([
    "Signature1",
    protectedBytes,
    aad === undefined ? new Uint8Array() : bytes(aad, "external AAD"),
    payload,
  ]);
}

/** Sign a payload, returning the CBOR serialization of COSE_Sign1. */
export async function signCoseSign1(
  signer: CoseSigner,
  payload: Uint8Array,
  opts?: CoseSign1SignOptions,
): Promise<Uint8Array> {
  const alg = algorithm(signer.alg);
  const p: Fields = new Map([[1, alg.id]]);
  const extra = own(opts, "protectedHeader");
  const u = own(opts, "unprotectedHeader") ?? new Map();
  check(
    (extra === undefined || extra instanceof Map) && u instanceof Map,
    "invalid header map",
  );
  if (extra) {
    for (const [label, value] of extra) p.set(label, value);
  }
  // Check the headers as they are serialized, not the caller's objects: a Map
  // or an array which answers differently each time is otherwise signed
  // unchecked. This also snapshots both maps before calling an async signer.
  const raw = encode(p);
  const unprotected = fields(encode(u));
  const serialized = fields(raw);
  check(serialized.get(1) === alg.id, "wrong signing algorithm");
  validate(serialized, unprotected);
  const content = new Uint8Array(bytes(payload, "payload"));
  const detached = own(opts, "detached") ?? false;
  const tagged = own(opts, "tagged") ?? true;
  check(
    typeof tagged === "boolean" && typeof detached === "boolean",
    "invalid COSE options",
  );
  const sig = await signer.sign(
    structure(raw, content, own(opts, "externalAad")),
  );
  return encode([
    raw,
    unprotected,
    detached ? null : content,
    bytes(sig, "signature", alg.sigSize),
  ], tagged ? [18] : []);
}

function parse(
  input: Uint8Array,
  opts: CoseDecodeOptions | undefined,
  cwt: boolean,
) {
  // Reject a message which is too long before copying or decoding it. A
  // detached payload is the caller's own and is not counted.
  const limit = own(opts, "maxLength");
  const max = limit === undefined ? 1048576 : limit;
  check(
    typeof max === "number" &&
      (Number.isSafeInteger(max) && max >= 0 || max === Infinity),
    "invalid maxLength",
  );
  check(size(bytes(input, "CBOR input")) <= max, "COSE message too long");
  const tags: number[] = [];
  const message = decode(input, tags);
  // RFC 8392 Section 7.2 permits an untagged message when the application
  // supplies its type. An outer CWT tag always requires an inner COSE tag.
  check(
    tags.length === 0 || tags.length === 1 && tags[0] === 18 ||
      cwt && tags.length === 2 && tags[0] === 61 && tags[1] === 18,
    "unexpected COSE tag",
  );
  check(Array.isArray(message) && message.length === 4, "expected COSE_Sign1");
  const [raw, u, payload, sig] = message;
  const protectedBytes = bytes(raw, "protected header");
  const p = fields(protectedBytes);
  check(u instanceof Map, "expected unprotected header map");
  validate(p, u);
  return {
    protectedHeader: p,
    unprotectedHeader: u,
    protectedBytes,
    payload: payload === null ? null : bytes(payload, "payload"),
    signature: bytes(sig, "signature"),
  };
}

/** Read unverified headers for trusted key lookup. Neither map is authenticated. */
export function decodeCoseSign1Header(input: Uint8Array): CoseHeaders;
/** Read unverified headers of a message of at most `maxLength` octets. */
export function decodeCoseSign1Header(
  input: Uint8Array,
  opts?: CoseDecodeOptions,
): CoseHeaders;
export function decodeCoseSign1Header(
  input: Uint8Array,
  opts?: CoseDecodeOptions,
): CoseHeaders {
  return decodeHeaders(input, opts, false);
}

export function decodeHeaders(
  input: Uint8Array,
  opts: CoseDecodeOptions | undefined,
  cwt: boolean,
): CoseHeaders {
  const { protectedHeader, unprotectedHeader, payload } = parse(
    input,
    opts,
    cwt,
  );
  check(!cwt || payload !== null, "CWT requires an embedded payload");
  return { protectedHeader, unprotectedHeader };
}

/** Verify a tagged or untagged COSE_Sign1. Rejects invalid signatures. */
export function verifyCoseSign1(
  verifier: CoseVerifier,
  input: Uint8Array,
  opts?: CoseSign1VerifyOptions,
): Promise<CoseSign1Result> {
  return verify(verifier, input, opts, false);
}

export async function verify(
  verifier: CoseVerifier,
  input: Uint8Array,
  opts: CoseSign1VerifyOptions | undefined,
  cwt: boolean,
): Promise<CoseSign1Result> {
  const alg = algorithm(verifier.alg);
  const {
    protectedHeader,
    unprotectedHeader,
    protectedBytes,
    payload,
    signature,
  } = parse(input, opts, cwt);
  check(protectedHeader.get(1) === alg.id, "wrong verification algorithm");
  const typ = cwt ? undefined : own(opts, "typ");
  if (typ !== undefined) check(protectedHeader.get(16) === typ, "wrong typ");
  check(signature.length === alg.sigSize, "invalid signature size");
  const detached = cwt ? undefined : own(opts, "detachedPayload");
  check(
    (payload === null) === (detached !== undefined),
    "unexpected or missing detached payload",
  );
  const content = payload ??
    new Uint8Array(bytes(detached, "detached payload"));
  const message = structure(protectedBytes, content, own(opts, "externalAad"));
  check(
    await verifier.verify(signature, message) === true,
    "invalid signature",
  );
  return { protectedHeader, unprotectedHeader, payload: content };
}
