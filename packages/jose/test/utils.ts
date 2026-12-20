import {
  type AkpAlgorithm,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  ML_KEM_1024,
  ML_KEM_512,
  ML_KEM_768,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
} from "../mod.ts";

/** An algorithm of the package, and what the specifications say about it. */
export interface AlgorithmCase {
  /** The algorithm under test. */
  alg: AkpAlgorithm;
  /** The value of "alg", and the name in the Web Cryptography API. */
  name: string;
  /** The size of the public key in octets. */
  pubSize: number;
  /** The size of the private key in octets. */
  privSize: number;
}

/**
 * The algorithms of the package. The sizes are written here again, from
 * FIPS 203 (Table 3), FIPS 204 (Table 2) and FIPS 205 (Table 2), and not
 * taken from the algorithms, which they test.
 */
export const ALGORITHMS: AlgorithmCase[] = [
  { alg: ML_DSA_44, name: "ML-DSA-44", pubSize: 1312, privSize: 32 },
  { alg: ML_DSA_65, name: "ML-DSA-65", pubSize: 1952, privSize: 32 },
  { alg: ML_DSA_87, name: "ML-DSA-87", pubSize: 2592, privSize: 32 },
  { alg: ML_KEM_512, name: "ML-KEM-512", pubSize: 800, privSize: 64 },
  { alg: ML_KEM_768, name: "ML-KEM-768", pubSize: 1184, privSize: 64 },
  { alg: ML_KEM_1024, name: "ML-KEM-1024", pubSize: 1568, privSize: 64 },
  {
    alg: SLH_DSA_SHAKE_128S,
    name: "SLH-DSA-SHAKE-128s",
    pubSize: 32,
    privSize: 64,
  },
  {
    alg: SLH_DSA_SHAKE_128F,
    name: "SLH-DSA-SHAKE-128f",
    pubSize: 32,
    privSize: 64,
  },
  {
    alg: SLH_DSA_SHAKE_192S,
    name: "SLH-DSA-SHAKE-192s",
    pubSize: 48,
    privSize: 96,
  },
  {
    alg: SLH_DSA_SHAKE_192F,
    name: "SLH-DSA-SHAKE-192f",
    pubSize: 48,
    privSize: 96,
  },
  {
    alg: SLH_DSA_SHAKE_256S,
    name: "SLH-DSA-SHAKE-256s",
    pubSize: 64,
    privSize: 128,
  },
  {
    alg: SLH_DSA_SHAKE_256F,
    name: "SLH-DSA-SHAKE-256f",
    pubSize: 64,
    privSize: 128,
  },
];

/** An algorithm which signs, for the tests of JWS. */
export interface SignatureAlgorithmCase {
  /** The name of the algorithm, which is the value of "alg". */
  name: string;
  /** The size of the signature in octets. */
  sigSize: number;
}

/**
 * The algorithms of the package which sign: the ones whose signers and
 * verifiers `@webpqc/mldsa` and `@webpqc/slhdsa` create. The package does
 * not know the sizes of their signatures, which are the ones of FIPS 204 and
 * FIPS 205: the tests give them to what signs in place of the algorithms.
 */
export const SIGNATURE_ALGORITHMS: SignatureAlgorithmCase[] = [
  { name: "ML-DSA-44", sigSize: 2420 },
  { name: "ML-DSA-65", sigSize: 3309 },
  { name: "ML-DSA-87", sigSize: 4627 },
  { name: "SLH-DSA-SHAKE-128s", sigSize: 7856 },
  { name: "SLH-DSA-SHAKE-128f", sigSize: 17088 },
  { name: "SLH-DSA-SHAKE-192s", sigSize: 16224 },
  { name: "SLH-DSA-SHAKE-192f", sigSize: 35664 },
  { name: "SLH-DSA-SHAKE-256s", sigSize: 29792 },
  { name: "SLH-DSA-SHAKE-256f", sigSize: 49856 },
];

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

/**
 * What a runtime may have to decode and to encode base64:
 * `Uint8Array.fromBase64` and `Uint8Array.prototype.toBase64`.
 */
export interface NativeBase64 {
  fromBase64?: (encoded: string, options?: object) => Uint8Array;
  toBase64?: (this: Uint8Array, options?: object) => string;
}

/**
 * The ones of a runtime, written with `atob` and `btoa`, for base64url
 * alone, which also record what they are given. As the ones of a runtime,
 * the decoder skips white space, takes padding and any bits in the last
 * character, and throws for anything else.
 */
export function emulatedBase64(): Required<NativeBase64> & {
  /** What the decoder was given. */
  decoded: string[];
  /** Copies of what the encoder was given. */
  encoded: Uint8Array[];
} {
  const decoded: string[] = [];
  const encoded: Uint8Array[] = [];
  // One for all, as the tests have it thrown many times.
  const invalid = new SyntaxError("not base64url");
  return {
    decoded,
    encoded,
    fromBase64(text) {
      decoded.push(text);
      let chars = text.replace(/[\t\n\f\r ]/g, "");
      if (chars.length % 4 === 0) {
        chars = chars.replace(/={1,2}$/, "");
      }
      if (chars.length % 4 === 1 || /[^\w-]/.test(chars)) {
        throw invalid;
      }
      const binary = atob(chars.replaceAll("-", "+").replaceAll("_", "/"));
      return Uint8Array.from(binary, (c) => c.charCodeAt(0));
    },
    toBase64() {
      if (Object.prototype.toString.call(this) !== "[object Uint8Array]") {
        throw new TypeError("not a Uint8Array");
      }
      // Of the octets which it really has, whatever it reports. It throws
      // for an array whose buffer is detached, as the one of a runtime.
      const bytes = Uint8Array.prototype.slice.call(this);
      encoded.push(bytes);
      return referenceEncode(bytes);
    },
  };
}

/**
 * Makes the runtime one which has `native` to decode and to encode base64,
 * and nothing for what `native` does not have: `{}` is a runtime which has
 * neither, where `Uint8Array` and its prototype have no such property of
 * their own, as in a runtime which was made before them.
 *
 * @returns What puts back what the runtime had.
 */
export function replaceNativeBase64(native: NativeBase64): () => void {
  // What `native` has itself: a test may have put others in Object.prototype.
  const own = (name: string): unknown =>
    Object.getOwnPropertyDescriptor(native, name)?.value;
  const targets: [Record<string, unknown>, string, unknown][] = [
    [
      Uint8Array as unknown as Record<string, unknown>,
      "fromBase64",
      own("fromBase64"),
    ],
    [
      Uint8Array.prototype as unknown as Record<string, unknown>,
      "toBase64",
      own("toBase64"),
    ],
  ];
  const saved = targets.map(([target, name]) =>
    Object.getOwnPropertyDescriptor(target, name)
  );
  for (const [target, name, value] of targets) {
    delete target[name];
    if (value !== undefined) {
      Object.defineProperty(target, name, {
        value,
        writable: true,
        configurable: true,
      });
    }
  }
  return () =>
    targets.forEach(([target, name], i) => {
      delete target[name];
      if (saved[i] !== undefined) {
        Object.defineProperty(target, name, saved[i]);
      }
    });
}

/**
 * Runs `f` in a runtime which {@link replaceNativeBase64} makes. What the
 * runtime had is put back when `f` returns, or when the promise which it
 * returns is settled.
 */
export function withNativeBase64<T>(native: NativeBase64, f: () => T): T {
  const restore = replaceNativeBase64(native);
  let result: T;
  try {
    result = f();
  } catch (e) {
    restore();
    throw e;
  }
  if (result instanceof Promise) {
    return result.finally(restore) as T;
  }
  restore();
  return result;
}

/** The JWK Thumbprint of RFC 9964, Section 6, written out step by step. */
export async function referenceThumbprint(
  alg: string,
  publicKey: Uint8Array,
  hash = "SHA-256",
): Promise<string> {
  const json = '{"alg":"' + alg + '","kty":"AKP","pub":"' +
    referenceEncode(publicKey) + '"}';
  const digest = await crypto.subtle.digest(
    hash,
    new TextEncoder().encode(json),
  );
  return referenceEncode(new Uint8Array(digest));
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
      if (
        typeof value === "object" && value !== null &&
        Object.hasOwn(value, "__proto__")
      ) {
        const proto = value.__proto__;
        delete value.__proto__;
        // A value which is not an object leaves the prototype as it is.
        if (typeof proto === "object") {
          Object.setPrototypeOf(value, proto);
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
