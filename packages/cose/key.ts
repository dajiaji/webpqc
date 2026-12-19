/** AKP COSE keys and thumbprints.
 * @module
 */
import { type AkpAlgorithm, algorithm } from "./src/alg.ts";
import { encode, type Fields, withKeyFields } from "./src/cbor.ts";
import { bytes, check, own } from "./src/errors.ts";
export { CoseError } from "./src/errors.ts";
export {
  type AkpAlgorithm,
  FN_DSA_1024,
  FN_DSA_512,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  SLH_DSA_SHAKE_128S,
} from "./src/alg.ts";

/** Optional COSE_Key parameters. Operations 1 and 2 mean sign and verify. */
export interface CoseKeyOptions {
  kid?: Uint8Array;
  keyOps?: (1 | 2)[];
}

function parameters(alg: AkpAlgorithm): AkpAlgorithm {
  const expected = algorithm(alg.alg);
  check(expected.id === alg.id, "wrong algorithm identifier");
  return expected;
}

function operations(value: unknown): number[] {
  check(
    Array.isArray(value) && value.length > 0 &&
      value.every((op) => op === 1 || op === 2) &&
      new Set(value).size === value.length,
    "invalid key_ops",
  );
  return value;
}

function exportKey(
  alg: AkpAlgorithm,
  pk: Uint8Array,
  sk: Uint8Array | undefined,
  opts?: CoseKeyOptions,
): Uint8Array {
  const map: Fields = new Map([[1, 7]]);
  const kid = own(opts, "kid");
  if (kid !== undefined) map.set(2, bytes(kid, "kid"));
  map.set(3, alg.id);
  const ops = own(opts, "keyOps");
  if (ops !== undefined) {
    const allowed = operations(ops);
    check(
      allowed.includes(sk === undefined ? 2 : 1),
      "key operation not permitted",
    );
    check(sk !== undefined || !allowed.includes(1), "public key cannot sign");
    map.set(4, allowed);
  }
  map.set(-1, bytes(pk, "public key", alg.pubSize));
  if (sk !== undefined) map.set(-2, bytes(sk, "private key", alg.privSize));
  return encode(map);
}

/** Encode a public key as an AKP COSE_Key (RFC 9964). */
export function exportPublicCoseKey(
  alg: AkpAlgorithm,
  pk: Uint8Array,
  opts?: CoseKeyOptions,
): Uint8Array {
  return exportKey(parameters(alg), pk, undefined, opts);
}

/** Encode a key pair. For ML-DSA pass the 32-byte seed. */
export function exportPrivateCoseKey(
  alg: AkpAlgorithm,
  pk: Uint8Array,
  sk: Uint8Array,
  opts?: CoseKeyOptions,
): Uint8Array {
  return exportKey(parameters(alg), pk, bytes(sk, "private key"), opts);
}

function checkOps(map: Fields, op: 1 | 2): void {
  if (map.has(4)) {
    const ops = operations(map.get(4));
    check(
      ops.includes(op) && (!ops.includes(1) || map.has(-2)),
      "key operation not permitted",
    );
  }
}

/** Check the optional key_ops restriction before using a COSE_Key. */
export function checkCoseKeyUsage(
  key: Uint8Array,
  usage: "sign" | "verify",
): void {
  check(usage === "sign" || usage === "verify", "invalid usage");
  withKeyFields(key, (map) => {
    check(usage !== "sign" || map.has(-2), "missing private key");
    checkOps(map, usage === "sign" ? 1 : 2);
  });
}

function validateKey(
  alg: AkpAlgorithm,
  map: Fields,
  priv: boolean,
): Uint8Array {
  check(
    map.get(1) === 7 && map.get(3) === alg.id,
    "unexpected key type or algorithm",
  );
  check(map.has(-2) === priv, "unexpected public/private key");
  if (map.has(2)) bytes(map.get(2), "kid");
  checkOps(map, priv ? 1 : 2);
  return bytes(map.get(-1), "public key", alg.pubSize);
}

/** Read a verification key. Rejects a key containing private material. */
export function importPublicCoseKey(
  alg: AkpAlgorithm,
  key: Uint8Array,
): Uint8Array {
  return withKeyFields(
    key,
    (map) => validateKey(parameters(alg), map, false).slice(),
  );
}

/** Read signing material without checking that it matches the public key. */
export function importPrivateCoseKey(
  alg: AkpAlgorithm,
  key: Uint8Array,
): Uint8Array {
  const expected = parameters(alg);
  return withKeyFields(key, (map) => {
    validateKey(expected, map, true);
    return bytes(map.get(-2), "private key", expected.privSize).slice();
  });
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (!(a instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Check both keys against a caller-supplied derivation from the private key.
 * The callback receives a temporary copy. Its returned private key is erased.
 */
export async function importKeyPairCoseKey(
  alg: AkpAlgorithm,
  key: Uint8Array,
  deriveKeyPair: (
    sk: Uint8Array,
  ) => [Uint8Array, Uint8Array] | Promise<[Uint8Array, Uint8Array]>,
): Promise<[Uint8Array, Uint8Array]> {
  check(typeof deriveKeyPair === "function", "invalid key derivation callback");
  const expected = parameters(alg);
  const [pk, sk] = withKeyFields(key, (map) => {
    const pub = validateKey(expected, map, true);
    const priv = bytes(map.get(-2), "private key", expected.privSize);
    return [pub.slice(), priv.slice()];
  });
  const copy = sk.slice();
  let derived: Uint8Array | undefined;
  try {
    const pair = await deriveKeyPair(copy);
    check(Array.isArray(pair), "invalid derived key pair");
    derived = bytes(pair[1], "derived private key");
    check(pair.length === 2, "invalid derived key pair");
    check(equal(pair[0], pk) && equal(derived, sk), "inconsistent key pair");
    return [pk, sk];
  } catch (e) {
    sk.fill(0);
    throw e;
  } finally {
    copy.fill(0);
    if (derived) Uint8Array.prototype.fill.call(derived, 0);
  }
}

/** Digest used by the COSE Key Thumbprint. Defaults to SHA-256. */
export interface CoseKeyThumbprintOptions {
  hash?: "SHA-256" | "SHA-384" | "SHA-512";
}

/** Compute the binary RFC 9679 thumbprint over kty, alg and pub only. */
export async function calculateCoseKeyThumbprint(
  alg: AkpAlgorithm,
  pk: Uint8Array,
  opts?: CoseKeyThumbprintOptions,
): Promise<Uint8Array> {
  const hash = own(opts, "hash") ?? "SHA-256";
  check(
    hash === "SHA-256" || hash === "SHA-384" || hash === "SHA-512",
    "unsupported digest",
  );
  const input = exportPublicCoseKey(alg, pk);
  return new Uint8Array(
    await crypto.subtle.digest(hash, input as BufferSource),
  );
}
