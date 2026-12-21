/**
 * ML-KEM of the runtime's Web Cryptography API (WICG
 * webcrypto-modern-algos). Support is detected by importing or generating
 * the key, as unsupported runtimes throw various errors.
 */

import { SEED_SIZE } from "./params.ts";

/** The ML-KEM operations, which TypeScript does not define yet. */
export interface KemSubtle extends SubtleCrypto {
  getPublicKey?(key: CryptoKey, usages: KeyUsage[]): Promise<CryptoKey>;
  encapsulateBits(
    algorithm: Algorithm,
    key: CryptoKey,
  ): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer }>;
  decapsulateBits(
    algorithm: Algorithm,
    key: CryptoKey,
    ciphertext: Uint8Array<ArrayBuffer>,
  ): Promise<ArrayBuffer>;
}

/** A key in the Web Cryptography API. */
export interface NativeKey {
  subtle: KemSubtle;
  key: CryptoKey;
}

interface Globals {
  process?: { versions?: { node?: string; llrt?: string } };
  navigator?: { userAgent?: string };
  Cloudflare?: unknown;
  Bun?: unknown;
  Deno?: unknown;
}

/** What tells the runtimes apart. */
function globals(): Globals {
  // dnt-shim-ignore
  return globalThis as Globals;
}

/**
 * Whether the Web Cryptography API is used where there is a fallback: not on
 * the versions of Node.js which print an `ExperimentalWarning` for it.
 * @internal
 */
export function nativeByDefault(
  name: string,
  g: Globals = globals(),
): boolean {
  const node = g.process?.versions?.node;
  // Bun, Deno, LLRT and Cloudflare Workers have `process.versions.node` as
  // well. Cloudflare Workers have no `navigator` with the compatibility flag
  // `no_global_navigator`.
  if (
    node === undefined || g.Bun !== undefined || g.Deno !== undefined ||
    g.process?.versions?.llrt !== undefined ||
    g.navigator?.userAgent === "Cloudflare-Workers" ||
    g.Cloudflare !== undefined
  ) {
    return true;
  }
  // Node.js warns for ML-KEM-512 in every version so far.
  if (name === "ML-KEM-512") return false;
  const [major, minor] = node.split(".").map(Number);
  return major >= 27 ||
    (major === 26 && minor >= 12) ||
    (major === 24 && minor >= 23);
}

/**
 * The Web Cryptography API, if it has the operations of ML-KEM: it may still
 * lack the parameter set. With `quiet`, which is for a caller that has a
 * fallback, it is undefined as well where Node.js would print a warning.
 * @internal
 */
export function nativeSubtle(
  name: string,
  quiet: boolean,
): KemSubtle | undefined {
  if (quiet && !nativeByDefault(name)) return undefined;
  // Not `globalThis` by itself, which dnt replaces with a proxy of its own
  // in the package for npm.
  const subtle = globalThis.crypto?.subtle as Partial<KemSubtle> | undefined;
  return typeof subtle?.encapsulateBits === "function" &&
      typeof subtle.decapsulateBits === "function"
    ? subtle as KemSubtle
    : undefined;
}

/**
 * Returns undefined if the key cannot be imported.
 * @internal
 */
export async function importNativeKey(
  subtle: KemSubtle | undefined,
  format: "raw-seed" | "raw-public",
  key: Uint8Array,
  name: string,
  usage: "encapsulateBits" | "decapsulateBits",
): Promise<NativeKey | undefined> {
  if (subtle === undefined) return undefined;
  try {
    return {
      subtle,
      key: await subtle.importKey(
        // not in the type definitions of TypeScript yet
        format as "raw",
        key as Uint8Array<ArrayBuffer>,
        { name },
        false,
        [usage as KeyUsage],
      ),
    };
  } catch {
    return undefined;
  }
}

// The usage of a generated key pair: a private key needs one, and a public
// key, which is only exported, needs none.
const GENERATED_USAGES = ["decapsulateBits" as KeyUsage];

function exportNativeKey(
  subtle: KemSubtle,
  format: "raw-seed" | "raw-public",
  key: CryptoKey,
): Promise<ArrayBuffer> {
  // not in the type definitions of TypeScript yet
  return subtle.exportKey(format as "raw", key);
}

/**
 * Generates a key pair in the Web Cryptography API, and exports it:
 * [publicKey, seed]. Returns undefined if the runtime cannot.
 * @internal
 */
export async function generateNativeKeyPair(
  subtle: KemSubtle | undefined,
  name: string,
  pkSize: number,
): Promise<[Uint8Array, Uint8Array] | undefined> {
  if (subtle === undefined) return undefined;
  let seed: Uint8Array | undefined;
  try {
    const pair = await subtle.generateKey(
      { name },
      true,
      GENERATED_USAGES,
    ) as CryptoKeyPair;
    const pk = new Uint8Array(
      await exportNativeKey(subtle, "raw-public", pair.publicKey),
    );
    seed = new Uint8Array(
      await exportNativeKey(subtle, "raw-seed", pair.privateKey),
    );
    if (pk.byteLength === pkSize && seed.byteLength === SEED_SIZE) {
      return [pk, seed];
    }
  } catch {
    // falls back
  }
  // A seed which is not returned is erased.
  seed?.fill(0);
  return undefined;
}

/**
 * The public key of a seed, which the Web Cryptography API derives. Returns
 * undefined if the runtime cannot.
 * @internal
 */
export async function deriveNativePublicKey(
  subtle: KemSubtle | undefined,
  name: string,
  seed: Uint8Array,
  pkSize: number,
): Promise<Uint8Array | undefined> {
  if (typeof subtle?.getPublicKey !== "function") return undefined;
  const native = await importNativeKey(
    subtle,
    "raw-seed",
    seed,
    name,
    "decapsulateBits",
  );
  if (native === undefined) return undefined;
  try {
    const pk = new Uint8Array(
      await exportNativeKey(
        subtle,
        "raw-public",
        await subtle.getPublicKey(native.key, []),
      ),
    );
    if (pk.byteLength === pkSize) return pk;
  } catch {
    // falls back
  }
  return undefined;
}

/**
 * Generates a key pair in the Web Cryptography API, whose private key stays
 * there and cannot be exported: [publicKey, privateKey]. Returns undefined
 * if the runtime cannot.
 * @internal
 */
export async function generateNativeKey(
  subtle: KemSubtle | undefined,
  name: string,
  pkSize: number,
): Promise<[Uint8Array, NativeKey] | undefined> {
  if (subtle === undefined) return undefined;
  try {
    const pair = await subtle.generateKey(
      { name },
      false,
      GENERATED_USAGES,
    ) as CryptoKeyPair;
    const pk = new Uint8Array(
      await exportNativeKey(subtle, "raw-public", pair.publicKey),
    );
    if (pk.byteLength === pkSize) {
      return [pk, { subtle, key: pair.privateKey }];
    }
  } catch {
    // falls back
  }
  return undefined;
}
