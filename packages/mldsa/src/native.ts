/**
 * Delegation to the runtime's Web Cryptography API (WICG
 * webcrypto-modern-algos). Support is detected by importing or generating
 * the key, as `SubtleCrypto.supports()` is unreliable (Deno 2.9) and
 * unsupported runtimes throw various errors.
 */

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
 * Deno can return false for valid signatures with a non-empty context.
 * Require a fallback on every Deno version, including future releases.
 * @internal
 */
export function useNativeContext(g: Globals = globals()): boolean {
  return g.Deno === undefined;
}

/**
 * Skip Node.js versions that issue a warning when a fallback is available.
 * @internal
 */
export function nativeByDefault(g: Globals = globals()): boolean {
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
  const [major, minor] = node.split(".").map(Number);
  return major >= 27 ||
    (major === 26 && minor >= 12) ||
    (major === 24 && minor >= 23);
}

/** @internal */
export function nativeSubtle(
  quiet: boolean,
): SubtleCrypto | undefined {
  if (quiet && !nativeByDefault()) return undefined;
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
  format: "raw-seed" | "raw-public",
  key: Uint8Array,
  name: string,
  usage: "sign" | "verify",
  reportInvalidKey = false,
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
  } catch (e) {
    if (reportInvalidKey && (e as Error)?.name === "DataError") {
      throw new Error(
        usage === "sign" ? "invalid private key" : "invalid public key",
      );
    }
    return undefined;
  }
}

/**
 * Generates a key pair in the Web Cryptography API, and exports it:
 * [publicKey, seed]. Returns undefined if the runtime cannot.
 * @internal
 */
export async function generateNativeKeyPair(
  subtle: SubtleCrypto | undefined,
  name: string,
  pkSize: number,
  seedSize: number,
): Promise<[Uint8Array, Uint8Array] | undefined> {
  if (subtle === undefined) return undefined;
  let seed: Uint8Array | undefined;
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
    seed = new Uint8Array(
      await subtle.exportKey("raw-seed" as "raw", pair.privateKey),
    );
    if (pk.byteLength === pkSize && seed.byteLength === seedSize) {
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

/** Derive a public key from a seed on runtimes supporting getPublicKey. */
export async function deriveNativePublicKey(
  subtle:
    | (SubtleCrypto & {
      getPublicKey?(key: CryptoKey, usages: KeyUsage[]): Promise<CryptoKey>;
    })
    | undefined,
  name: string,
  seed: Uint8Array,
  size: number,
): Promise<Uint8Array | undefined> {
  if (typeof subtle?.getPublicKey !== "function") return undefined;
  const native = await importNativeKey(subtle, "raw-seed", seed, name, "sign");
  if (!native) return undefined;
  try {
    const key = await subtle.getPublicKey(native.key, ["verify"]);
    const pk = new Uint8Array(
      await subtle.exportKey("raw-public" as "raw", key),
    );
    if (pk.byteLength === size) return pk;
  } catch {
    // The runtime may support import but not derivation or export.
  }
  return undefined;
}
