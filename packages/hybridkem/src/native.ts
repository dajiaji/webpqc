/**
 * Delegation of a hybrid KEM as a whole to the runtime's Web Cryptography API
 * (WICG webcrypto-modern-algos). Support is detected by importing the key, as
 * unsupported runtimes throw various errors.
 */

import type { HybridKemParams } from "./interfaces.ts";

/** The KEM operations, which TypeScript does not define yet. */
export interface KemSubtle extends SubtleCrypto {
  encapsulateBits(
    algorithm: Algorithm,
    key: CryptoKey,
  ): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer }>;
  decapsulateBits(
    algorithm: Algorithm,
    key: CryptoKey,
    ciphertext: Uint8Array<ArrayBuffer>,
  ): Promise<ArrayBuffer>;
  /** Not in every runtime which has the operations above. */
  getPublicKey?(key: CryptoKey, usages: KeyUsage[]): Promise<CryptoKey>;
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
 * Whether the hybrid KEM of the Web Cryptography API is used by a function
 * which has a fallback: not on the versions of Node.js which print a
 * warning for it. A function without a fallback uses it there too.
 * @internal
 */
export function nativeByDefault(
  params: Pick<HybridKemParams, "node">,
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
  // What the hybrid KEM tells of Node.js: nothing, if every version warns.
  const lines = params.node;
  if (lines === undefined || lines.length === 0) return false;
  const [major, minor] = node.split(".").map(Number);
  for (const [m, n] of lines) {
    if (major === m) return minor >= n;
  }
  return major > lines[lines.length - 1][0];
}

/**
 * The Web Cryptography API, if it has the operations of a KEM: it may still
 * lack the hybrid KEM. With `quiet`, which is for a caller that has a
 * fallback, it is undefined as well where Node.js would print a warning.
 * @internal
 */
export function nativeSubtle(
  params: Pick<HybridKemParams, "node">,
  quiet: boolean,
): KemSubtle | undefined {
  if (quiet && !nativeByDefault(params)) return undefined;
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

/**
 * Generates a key pair of the hybrid KEM in the Web Cryptography API, and
 * exports it: [publicKey, seed]. Returns undefined if the runtime cannot.
 * @internal
 */
export async function generateNativeKeyPair(
  subtle: KemSubtle | undefined,
  params: Pick<
    HybridKemParams,
    "name" | "pqPublicKeySize" | "tPublicKeySize"
  >,
  seedSize: number,
): Promise<[Uint8Array, Uint8Array] | undefined> {
  if (subtle === undefined) return undefined;
  let seed: Uint8Array | undefined;
  try {
    // A private key needs a usage, and a public key, which is only exported,
    // needs none.
    const pair = await subtle.generateKey(
      { name: params.name },
      true,
      ["decapsulateBits" as KeyUsage],
    ) as CryptoKeyPair;
    // The formats are not in the type definitions of TypeScript yet.
    const pk = new Uint8Array(
      await subtle.exportKey("raw-public" as "raw", pair.publicKey),
    );
    seed = new Uint8Array(
      await subtle.exportKey("raw-seed" as "raw", pair.privateKey),
    );
    if (
      pk.byteLength === params.pqPublicKeySize + params.tPublicKeySize &&
      seed.byteLength === seedSize
    ) {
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
  params: Pick<
    HybridKemParams,
    "name" | "pqPublicKeySize" | "tPublicKeySize"
  >,
  seed: Uint8Array,
): Promise<Uint8Array | undefined> {
  if (typeof subtle?.getPublicKey !== "function") return undefined;
  const native = await importNativeKey(
    subtle,
    "raw-seed",
    seed,
    params.name,
    "decapsulateBits",
  );
  if (native === undefined) return undefined;
  try {
    const pk = new Uint8Array(
      await subtle.exportKey(
        // not in the type definitions of TypeScript yet
        "raw-public" as "raw",
        await subtle.getPublicKey(native.key, []),
      ),
    );
    if (pk.byteLength === params.pqPublicKeySize + params.tPublicKeySize) {
      return pk;
    }
  } catch {
    // falls back
  }
  return undefined;
}
