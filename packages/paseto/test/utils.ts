import {
  type CreateMlDsaSigner,
  type CreateMlDsaVerifier,
  createV5Decryptor,
  createV5Encryptor,
  createV5Signer,
  createV5Verifier,
  createV6Decryptor,
  createV6Encryptor,
  createV6Signer,
  createV6Verifier,
  type DeriveMlDsaKeyPair,
  encodeV5LocalKey,
  encodeV5PublicKey,
  encodeV5SecretKey,
  encodeV6LocalKey,
  encodeV6PublicKey,
  encodeV6SecretKey,
  type PasetoDecryptor,
  type PasetoEncryptor,
  type PasetoSigner,
  type PasetoVerifier,
} from "../mod.ts";

declare const Deno: undefined;
const isDeno = () => typeof Deno !== "undefined";

/** Where the test vectors are, from where the tests run. */
export function testVectorPath(): string {
  if (isDeno()) {
    return "./test/vectors";
  }
  return "../../../packages/paseto/test/vectors";
}

export function hexToBytes(v: string): Uint8Array {
  if (v.length % 2 !== 0 || /[^\da-f]/i.test(v)) {
    throw new Error("Not hex string.");
  }
  const res = new Uint8Array(v.length / 2);
  for (let i = 0; i < res.length; i++) {
    res[i] = parseInt(v.substring(2 * i, 2 * i + 2), 16);
  }
  return res;
}

export function bytesToHex(v: Uint8Array): string {
  return [...v].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export const utf8 = (text: string): Uint8Array =>
  new TextEncoder().encode(text);

export const textOf = (bytes: Uint8Array): string =>
  new TextDecoder().decode(bytes);

/** The octets `start`, `start + 1`, ... */
export function sequence(n: number, start = 0): Uint8Array {
  return Uint8Array.from({ length: n }, (_, i) => (start + i) & 0xff);
}

/** Random octets: `getRandomValues` fills at most 65536 at a time. */
export function randomBytes(n: number): Uint8Array {
  const bytes = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) {
    crypto.getRandomValues(bytes.subarray(i, i + 65536));
  }
  return bytes;
}

/**
 * base64url without padding, by `btoa`: an implementation which shares
 * nothing with the one under test.
 */
export function referenceEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

/** base64url without padding, by `atob`. */
export function referenceDecode(encoded: string): Uint8Array {
  const binary = atob(encoded.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

/**
 * PAE of the specification, written with a DataView: an implementation
 * which shares nothing with the one under test.
 */
export function referencePae(pieces: Uint8Array[]): Uint8Array {
  const size = pieces.reduce((n, p) => n + 8 + p.length, 8);
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  view.setBigUint64(0, BigInt(pieces.length), true);
  let offset = 8;
  for (const piece of pieces) {
    view.setBigUint64(offset, BigInt(piece.length), true);
    out.set(piece, offset + 8);
    offset += 8 + piece.length;
  }
  return out;
}

/** A version of the package, and what the specification says about it. */
export interface VersionCase {
  /** The version: "v5" or "v6". */
  version: string;
  /** The parameter set of ML-DSA of "public". */
  alg: string;
  /** The size of a public key of the parameter set, in octets. */
  pkSize: number;
  /** The size of a signature of the parameter set, in octets. */
  sigSize: number;
  /** The size of the authentication tag of "local", in octets. */
  tagSize: number;
  createEncryptor: (key: string) => Promise<PasetoEncryptor>;
  createDecryptor: (key: string) => Promise<PasetoDecryptor>;
  createSigner: (
    key: string,
    deriveKeyPair: DeriveMlDsaKeyPair,
    createSigner: CreateMlDsaSigner,
  ) => Promise<PasetoSigner>;
  createVerifier: (
    key: string,
    createVerifier: CreateMlDsaVerifier,
  ) => Promise<PasetoVerifier>;
  /** What the package makes the keys of the version out of octets with. */
  encodeLocalKey: (key: Uint8Array) => string;
  encodeSecretKey: (seed: Uint8Array) => string;
  encodePublicKey: (pk: Uint8Array) => string;
}

/**
 * The versions of the package. The sizes are written here again, from the
 * specification (Version 5 and Version 6) and FIPS 204 (Table 2), and not
 * taken from the package, which they test.
 */
export const VERSIONS: VersionCase[] = [
  {
    version: "v5",
    alg: "ML-DSA-87",
    pkSize: 2592,
    sigSize: 4627,
    tagSize: 48,
    createEncryptor: createV5Encryptor,
    createDecryptor: createV5Decryptor,
    createSigner: createV5Signer,
    createVerifier: createV5Verifier,
    encodeLocalKey: encodeV5LocalKey,
    encodeSecretKey: encodeV5SecretKey,
    encodePublicKey: encodeV5PublicKey,
  },
  {
    version: "v6",
    alg: "ML-DSA-44",
    pkSize: 1312,
    sigSize: 2420,
    tagSize: 32,
    createEncryptor: createV6Encryptor,
    createDecryptor: createV6Decryptor,
    createSigner: createV6Signer,
    createVerifier: createV6Verifier,
    encodeLocalKey: encodeV6LocalKey,
    encodeSecretKey: encodeV6SecretKey,
    encodePublicKey: encodeV6PublicKey,
  },
];

/** A type of PASERK which is a key as it is. */
export type KeyType = "local" | "secret" | "public";

/**
 * The PASERK of a key: the header of the type of the version, and the octets
 * in base64url. It is written here again from the specification of PASERK
 * (the types "local", "secret" and "public"), and not with the package, which
 * it tests.
 */
export function paserk(
  version: string,
  type: KeyType,
  octets: Uint8Array,
): string {
  return `k${version.slice(1)}.${type}.${referenceEncode(octets)}`;
}

/** The alphabet of base64url, in the order of the values. */
const BASE64URL =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * What is not the key of a type of a version, each with what it is: neither
 * the octets alone, nor the key of the other version or of another type of
 * as many octets, nor anything but the header and the one encoding of the
 * octets.
 *
 * @param version The version: "v5" or "v6".
 * @param type The type of the key.
 * @param octets The octets of a key of the type of the version.
 */
export function notKeys(
  version: string,
  type: KeyType,
  octets: Uint8Array,
): [string, unknown][] {
  const key = paserk(version, type, octets);
  const data = key.slice(key.lastIndexOf(".") + 1);
  const n = version.slice(1);
  const types: KeyType[] = ["local", "secret", "public"];
  const cases: [string, unknown][] = [
    ["undefined", undefined],
    ["null", null],
    ["the octets alone", octets],
    ["the buffer of the octets", octets.buffer],
    ["an array of the octets", Array.from(octets)],
    ["the octets in hexadecimal", bytesToHex(octets)],
    ["the octets in base64url, without the header", data],
    ["the header alone", key.slice(0, key.lastIndexOf(".") + 1)],
    ["a String object of the key", new String(key)],
    ["an object which gives the key as a string", { toString: () => key }],
    ["an array of the key", [key]],
    [
      "the key of the other version",
      paserk(n === "5" ? "v6" : "v5", type, octets),
    ],
    ...types.filter((t) => t !== type).map((t): [string, unknown] => [
      `the key of the type "${t}"`,
      paserk(version, t, octets),
    ]),
    ["the header of a token", `${version}.${type}.${data}`],
    ["a header in upper case", `K${key.slice(1)}`],
    ["a header without its last dot", `k${n}.${type}${data}`],
    ["the ID of the key", `k${n}.${type[0]}id.${data}`],
    ["a key which is wrapped", `k${n}.${type}-wrap.pie.${data}`],
    ["a space before the key", ` ${key}`],
    ["a space after the key", `${key} `],
    ["a line feed after the key", `${key}\n`],
    ["padding", `${key}=`],
    ["a dot after the key", `${key}.`],
    ["another part after the key", `${key}.AA`],
    ["a character less", key.slice(0, -1)],
    ["a character more", `${key}A`],
    ["a character which is not of base64url", `${key.slice(0, -1)}*`],
  ];
  if (/[-_]/.test(data)) {
    cases.push([
      "base64 which is not base64url",
      key.slice(0, -data.length) +
      data.replaceAll("-", "+").replaceAll("_", "/"),
    ]);
  }
  // The last character has bits which are not a part of the octets, unless
  // the octets are a multiple of 3: one of them set is another encoding.
  if (octets.length % 3 !== 0) {
    const last = BASE64URL.indexOf(key.at(-1)!);
    cases.push([
      "a bit which is not a part of the octets",
      key.slice(0, -1) + BASE64URL[last + 1],
    ]);
  }
  return cases;
}

/** The key of "local" of a version for its octets. */
export function localKey(v: VersionCase, key: Uint8Array): string {
  return paserk(v.version, "local", key);
}

/** The private key of "public" of a version for its seed. */
export function secretKey(v: VersionCase, seed: Uint8Array): string {
  return paserk(v.version, "secret", seed);
}

/** The public key of "public" of a version for its octets. */
export function publicKey(v: VersionCase, pk: Uint8Array): string {
  return paserk(v.version, "public", pk);
}

/**
 * Octets which depend on every octet of the input, as many as asked for:
 * FNV-1a for the input, and xorshift for the octets.
 */
export function toyExpand(input: Uint8Array, size: number): Uint8Array {
  let x = 0x811c9dc5;
  for (const b of input) {
    x = Math.imul(x ^ b, 0x01000193) >>> 0;
  }
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    out[i] = x & 0xff;
  }
  return out;
}

/** What a toy of ML-DSA is called with, for the tests to look at. */
export interface ToyCalls {
  /** The seeds which `deriveKeyPair` was given, as they are afterwards. */
  derived: Uint8Array[];
  /** The private keys which `createSigner` was given. */
  signerKeys: Uint8Array[];
  /** The messages which were signed. */
  signed: Uint8Array[];
  /** The messages which were verified. */
  verified: Uint8Array[];
  /** How many signers were destroyed. */
  destroyed: number;
}

/** A toy of the functions of ML-DSA which the package is given. */
export interface ToyMlDsa {
  deriveKeyPair: DeriveMlDsaKeyPair;
  createSigner: CreateMlDsaSigner;
  createVerifier: CreateMlDsaVerifier;
  /** The public key of a seed. */
  publicKeyOf(seed: Uint8Array): Uint8Array;
  calls: ToyCalls;
}

/**
 * A signature scheme of no security, which the tests of the functions do
 * not need: the name of a parameter set of ML-DSA, and the sizes of its
 * public key and of its signature. The public key is octets which depend on
 * the seed, and a signature is octets which depend on the public key and on
 * the message, so who has the public key can tell that it is one.
 */
export function toyMlDsa(
  alg: string,
  pkSize: number,
  sigSize: number,
): ToyMlDsa {
  const calls: ToyCalls = {
    derived: [],
    signerKeys: [],
    signed: [],
    verified: [],
    destroyed: 0,
  };
  const publicKeyOf = (seed: Uint8Array) => toyExpand(seed, pkSize);
  const signatureOf = (pk: Uint8Array, msg: Uint8Array) => {
    const input = new Uint8Array(pk.length + msg.length);
    input.set(pk);
    input.set(msg, pk.length);
    return toyExpand(input, sigSize);
  };
  return {
    calls,
    publicKeyOf,
    deriveKeyPair: (seed) => {
      calls.derived.push(seed);
      return Promise.resolve([publicKeyOf(seed), seed.slice()]);
    },
    createSigner: (sk) => {
      calls.signerKeys.push(sk);
      const pk = publicKeyOf(sk);
      let destroyed = false;
      return Promise.resolve({
        alg,
        sign: (msg: Uint8Array) => {
          if (destroyed) {
            throw new Error("the toy signer is destroyed");
          }
          calls.signed.push(msg.slice());
          return signatureOf(pk, msg);
        },
        destroy: () => {
          destroyed = true;
          calls.destroyed++;
        },
      });
    },
    createVerifier: (pk) => {
      const key = pk.slice();
      return Promise.resolve({
        alg,
        verify: (sig: Uint8Array, msg: Uint8Array) => {
          calls.verified.push(msg.slice());
          const expected = signatureOf(key, msg);
          return sig.length === expected.length &&
            sig.every((b, i) => b === expected[i]);
        },
      });
    },
  };
}

/**
 * Runs `f` with `JSON.parse` replaced by one which does as the one of LLRT
 * (v0.10.0-beta) does: it calls no reviver, and it takes a member named
 * "__proto__" for the prototype of the object, and not for a member.
 */
export async function withLlrtJsonParse<T>(
  f: () => T | Promise<T>,
): Promise<T> {
  const parse = JSON.parse;
  JSON.parse = (text: string) =>
    parse(text, (_key, value) => {
      // Not Object.hasOwn, for which dnt would add a polyfill to the tests.
      const own = typeof value === "object" && value !== null &&
        Object.getOwnPropertyDescriptor(value, "__proto__");
      if (own) {
        delete value.__proto__;
        // A value which is not an object leaves the prototype as it is.
        if (typeof own.value === "object") {
          Object.setPrototypeOf(value, own.value);
        }
      }
      return value;
    });
  try {
    return await f();
  } finally {
    JSON.parse = parse;
  }
}
