/** Signed CBOR Web Tokens (RFC 8392).
 * @module
 */
import { encode, type Fields, fields, type Label } from "./src/cbor.ts";
import { bytes, check, own } from "./src/errors.ts";
import {
  type CoseDecodeOptions,
  type CoseHeaders,
  type CoseSign1SignOptions,
  type CoseSigner,
  type CoseVerifier,
  decodeHeaders,
  signCoseSign1,
  verify,
} from "./src/sign1.ts";
export { CoseError } from "./src/errors.ts";

/** Registered claims use their short names. Additional claims retain their wire labels. */
export interface CwtClaims {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  cti?: Uint8Array;
  extra?: Fields;
}

/** A signed CWT uses an embedded payload and tag 18. Set tagged to add tag 61. */
export type CwtSignOptions = Omit<CoseSign1SignOptions, "detached">;

/** Times and durations are in seconds. An audience claim requires an expected audience. */
export interface CwtVerifyOptions {
  /** Accept legacy tokens without typ. A conflicting type is always rejected. */
  allowMissingTyp?: boolean;
  /** The most octets the token may have. Defaults to 1,048,576 (1 MiB).
   * Pass Infinity for no limit.
   */
  maxLength?: number;
  externalAad?: Uint8Array;
  issuer?: string;
  subject?: string;
  audience?: string;
  now?: number;
  clockTolerance?: number;
  maxTokenAge?: number;
  requiredClaims?: Label[];
}

/** The claims of a verified CWT and the COSE headers. */
export interface CwtVerifyResult extends CoseHeaders {
  claims: CwtClaims;
}

const names = ["iss", "sub", "aud", "exp", "nbf", "iat", "cti"] as const;
function registered(label: Label): label is number {
  return typeof label === "number" && Number.isInteger(label) && label >= 1 &&
    label <= names.length;
}

function claimsOf(map: Fields): CwtClaims {
  const claims: CwtClaims = Object.create(null);
  for (const [label, value] of map) {
    if (!registered(label)) {
      (claims.extra ??= new Map()).set(label, value);
      continue;
    }
    const name = names[label - 1];
    switch (name) {
      case "iss":
      case "sub":
        check(typeof value === "string", "invalid " + name);
        claims[name] = value;
        break;
      case "aud":
        check(
          typeof value === "string" ||
            Array.isArray(value) && value.length > 0 &&
              value.every((v) => typeof v === "string"),
          "invalid aud",
        );
        claims.aud = value as string | string[];
        break;
      case "cti":
        claims.cti = bytes(value, "cti");
        break;
      default:
        check(
          typeof value === "number" && Number.isFinite(value),
          "invalid " + name,
        );
        claims[name] = value;
    }
  }
  return claims;
}

// CoAP Content-Format 61 is independent of the optional outer CBOR tag 61.
function checkCwtType(header: Fields, allowMissing: boolean): void {
  const typ = header.get(16);
  check(
    typ === 61 || typ === "application/cwt" ||
      (allowMissing && !header.has(16)),
    "missing or invalid CWT typ",
  );
}

/** Read unverified headers for key lookup, including from a tag 61 CWT. */
export function decodeCwtHeader(token: Uint8Array): CoseHeaders;
/** Read unverified headers of a token of at most `maxLength` octets. */
export function decodeCwtHeader(
  token: Uint8Array,
  opts?: CoseDecodeOptions,
): CoseHeaders;
export function decodeCwtHeader(
  token: Uint8Array,
  opts?: CoseDecodeOptions,
): CoseHeaders {
  return decodeHeaders(token, opts, true);
}

/** Sign the CBOR claims set with protected typ 61 by default (RFC 9596). */
export async function signCwt(
  signer: CoseSigner,
  claims: CwtClaims,
  opts?: CwtSignOptions,
): Promise<Uint8Array> {
  check(
    claims !== null && typeof claims === "object" && !Array.isArray(claims),
    "invalid claims",
  );
  const map: Fields = new Map();
  for (const name of Object.keys(claims)) {
    check(
      name === "extra" || names.some((x) => x === name),
      "use extra for custom claims",
    );
  }
  for (const [i, name] of names.entries()) {
    const value = own(claims, name);
    if (value !== undefined) map.set(i + 1, value);
  }
  const extra = own(claims, "extra");
  if (extra !== undefined) {
    check(extra instanceof Map, "invalid extra claims");
    for (const [label, value] of extra) {
      check(!registered(label), "duplicate registered claim");
      map.set(label, value);
    }
  }
  // Check the claims as they are serialized, not the caller's objects.
  const payload = encode(map, [], true);
  claimsOf(fields(payload, true));
  const tagged = own(opts, "tagged") ?? false;
  check(typeof tagged === "boolean", "invalid CWT tag option");
  const header = own(opts, "protectedHeader");
  check(header === undefined || header instanceof Map, "invalid header map");
  const protectedHeader: Fields = new Map(header);
  if (!protectedHeader.has(16)) protectedHeader.set(16, 61);
  checkCwtType(protectedHeader, false);
  const signed = await signCoseSign1(signer, payload, {
    protectedHeader,
    unprotectedHeader: own(opts, "unprotectedHeader"),
    externalAad: own(opts, "externalAad"),
    tagged: true,
    detached: false,
  });
  if (!tagged) return signed;
  const token = new Uint8Array(signed.length + 2);
  token.set([0xd8, 61]);
  token.set(signed, 2);
  return token;
}

function validate(claims: CwtClaims, opts?: CwtVerifyOptions): void {
  const required = own(opts, "requiredClaims") ?? [];
  check(Array.isArray(required), "invalid requiredClaims");
  for (const label of required) {
    const name = registered(label)
      ? names[label - 1]
      : names.find((n) => n === label);
    check(
      name ? claims[name] !== undefined : claims.extra?.has(label),
      "missing required claim " + label,
    );
  }
  const issuer = own(opts, "issuer");
  const subject = own(opts, "subject");
  const audience = own(opts, "audience");
  check(issuer === undefined || issuer === claims.iss, "wrong issuer");
  check(subject === undefined || subject === claims.sub, "wrong subject");
  if (claims.aud !== undefined || audience !== undefined) {
    check(
      typeof audience === "string" &&
        (Array.isArray(claims.aud)
          ? claims.aud.includes(audience)
          : claims.aud === audience),
      "wrong audience",
    );
  }
  const now = own(opts, "now") ?? Date.now() / 1000;
  const tolerance = own(opts, "clockTolerance") ?? 0;
  const age = own(opts, "maxTokenAge");
  check(
    Number.isFinite(now) && Number.isFinite(tolerance) && tolerance >= 0,
    "invalid clock",
  );
  if (claims.exp !== undefined) {
    check(now - tolerance < claims.exp, "expired CWT");
  }
  if (claims.nbf !== undefined) {
    check(now + tolerance >= claims.nbf, "CWT not yet valid");
  }
  if (claims.iat !== undefined) {
    check(now + tolerance >= claims.iat, "future iat");
  }
  if (age !== undefined) {
    check(Number.isFinite(age) && age >= 0, "invalid maxTokenAge");
    check(
      claims.iat !== undefined && now - tolerance - claims.iat <= age,
      "missing iat or CWT too old",
    );
  }
}

/** Verify the signature before interpreting or validating any claims. */
export async function verifyCwt(
  verifier: CoseVerifier,
  token: Uint8Array,
  opts?: CwtVerifyOptions,
): Promise<CwtVerifyResult> {
  const allowMissing = own(opts, "allowMissingTyp");
  check(
    allowMissing === undefined || typeof allowMissing === "boolean",
    "invalid allowMissingTyp",
  );
  const { protectedHeader, unprotectedHeader, payload } = await verify(
    verifier,
    token,
    opts,
    true,
  );
  checkCwtType(protectedHeader, allowMissing === true);
  const claims = claimsOf(fields(payload, true));
  validate(claims, opts);
  return { protectedHeader, unprotectedHeader, claims };
}
