/**
 * Delegation of a hybrid KEM as a whole to the runtime's Web Cryptography API
 * (WICG webcrypto-modern-algos). Support is detected by importing the key, as
 * unsupported runtimes throw various errors.
 */

import type { HybridKemParams } from "./interfaces.ts";

/** See `KemCreateOptions.useWebCrypto`. */
export type WebCryptoOption = boolean | "auto";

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
 * Whether `"auto"` delegates: not on Node.js versions which warn.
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
 * The option `useWebCrypto`: whether it lets the Web Cryptography API be
 * used at all.
 * @internal
 */
export function webCryptoAllowed(option: WebCryptoOption | undefined): boolean {
  if (option === false) return false;
  if (option !== true && (option ?? "auto") !== "auto") {
    throw new Error('useWebCrypto must be a boolean or "auto"');
  }
  return true;
}

/**
 * The Web Cryptography API of the runtime, if it has one and the option
 * `useWebCrypto` lets it be used.
 * @internal
 */
export function subtleOf(
  option: WebCryptoOption | undefined,
): SubtleCrypto | undefined {
  // Not `globalThis` by itself, which dnt replaces with a proxy of its own
  // in the package for npm.
  return webCryptoAllowed(option) ? globalThis.crypto?.subtle : undefined;
}

/** @internal */
export function nativeSubtle(
  option: WebCryptoOption | undefined,
  params: Pick<HybridKemParams, "node">,
): KemSubtle | undefined {
  // The option is checked first, whatever the runtime is.
  const subtle = subtleOf(option) as Partial<KemSubtle> | undefined;
  if (option !== true && !nativeByDefault(params)) return undefined;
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
