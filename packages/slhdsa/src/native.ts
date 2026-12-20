/**
 * Delegation to the runtime's Web Cryptography API (WICG
 * webcrypto-modern-algos). Support is detected by importing or generating
 * the key, as unsupported runtimes throw various errors.
 */

/** See `SlhDsaCreateOptions.useWebCrypto`. */
export type WebCryptoOption = boolean | "auto";

/** A key in the Web Cryptography API. */
export interface NativeKey {
  subtle: SubtleCrypto;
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
 * Whether `"auto"` delegates: not on Node.js, which has no SLH-DSA so far,
 * and printed a warning for ML-DSA at first.
 * @internal
 */
export function nativeByDefault(g: Globals = globals()): boolean {
  // Bun, Deno, LLRT and Cloudflare Workers have `process.versions.node` as
  // well. Cloudflare Workers have no `navigator` with the compatibility flag
  // `no_global_navigator`.
  return g.process?.versions?.node === undefined || g.Bun !== undefined ||
    g.Deno !== undefined || g.process?.versions?.llrt !== undefined ||
    g.navigator?.userAgent === "Cloudflare-Workers" ||
    g.Cloudflare !== undefined;
}

/** @internal */
export function nativeSubtle(
  option: WebCryptoOption | undefined,
): SubtleCrypto | undefined {
  if (option === false) return undefined;
  if (option !== true && (option ?? "auto") !== "auto") {
    throw new Error('useWebCrypto must be a boolean or "auto"');
  }
  if (option !== true && !nativeByDefault()) return undefined;
  // Not `globalThis` by itself, which dnt replaces with a proxy of its own
  // in the package for npm.
  return globalThis.crypto?.subtle;
}

/**
 * Returns undefined if the key cannot be imported.
 * @internal
 */
export async function importNativeKey(
  subtle: SubtleCrypto | undefined,
  format: "raw-private" | "raw-public",
  key: Uint8Array,
  name: string,
  usage: "sign" | "verify",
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
        [usage],
      ),
    };
  } catch {
    return undefined;
  }
}

/**
 * Generates a key pair in the Web Cryptography API, and exports it:
 * [publicKey, privateKey]. Returns undefined if the runtime cannot.
 *
 * @param n The security parameter in octets: the public key has 2n octets,
 *   and the private key 4n, which ends with the public key.
 * @internal
 */
export async function generateNativeKeyPair(
  subtle: SubtleCrypto | undefined,
  name: string,
  n: number,
): Promise<[Uint8Array, Uint8Array] | undefined> {
  if (subtle === undefined) return undefined;
  let sk: Uint8Array | undefined;
  try {
    // A private key needs a usage, and a public key, which is only
    // exported, needs none.
    const pair = await subtle.generateKey(
      { name },
      true,
      ["sign"],
    ) as CryptoKeyPair;
    // The formats are not in the type definitions of TypeScript yet.
    const pk = new Uint8Array(
      await subtle.exportKey("raw-public" as "raw", pair.publicKey),
    );
    sk = new Uint8Array(
      await subtle.exportKey("raw-private" as "raw", pair.privateKey),
    );
    if (pk.byteLength === 2 * n && sk.byteLength === 4 * n) {
      // Both are public values.
      let diff = 0;
      for (let i = 0; i < 2 * n; i++) {
        diff |= pk[i] ^ sk[2 * n + i];
      }
      if (diff === 0) return [pk, sk];
    }
  } catch {
    // falls back
  }
  // A private key which is not returned is erased.
  sk?.fill(0);
  return undefined;
}

/**
 * The parameters have the context themselves, an empty one as well, and no
 * prototype: the Web Cryptography API reads the members of a dictionary as
 * properties, inherited ones as well, so that a `context` of
 * `Object.prototype`, which something else has polluted, would be taken for
 * the context of parameters which have none. A runtime may read it from what
 * it has made of the parameters as well, as Node.js 25 does, which only a
 * member of their own prevents. An empty context is the default one, so that
 * it also works without support of a context.
 * @internal
 */
export function nativeParams(
  name: string,
  context: Uint8Array,
): Algorithm {
  return { __proto__: null, name, context } as unknown as Algorithm;
}
