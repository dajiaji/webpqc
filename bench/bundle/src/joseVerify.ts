/**
 * Runtime verification of the generated bundles of a JOSE suite.
 *
 * The keygen bundles give a key pair each, as JWKs: the one which derives it
 * from a seed has to give the same one for the same seed, and `jose`
 * (panva/jose), which cannot, generates one. With each of these key pairs,
 * every thumbprint bundle must compute the same JWK Thumbprint, and every
 * verify bundle must accept the JWS and the JWT which every sign bundle
 * signed, and return their payload and claims, cross-library. A verify
 * bundle must also reject the JWS with another payload, and the JWT for
 * another audience. This guarantees that the measured bundles are functional
 * and interoperable, not trivially tree-shaken away.
 *
 * The bundles of `jose` and of `@webpqc/jose` alone sign and verify with the
 * Web Cryptography API, so they need a runtime which has the algorithm in
 * it, such as Node.js 24.
 */

import { pathToFileURL } from "node:url";

import { exportOf, JOSE_LIBS } from "./joseLibs.ts";
import type { JoseLib } from "./joseLibs.ts";
import type { JoseRole, JoseSuite } from "./suites.ts";
import type { BundleFiles } from "./verify.ts";

type Jwk = Record<string, unknown>;
type Claims = Record<string, unknown>;
type Expected = { issuer: string; audience: string };
type KeyPair = { publicJwk: Jwk; privateJwk: Jwk };

type KeygenFn = (seed: Uint8Array) => Promise<KeyPair>;
type ThumbprintFn = (publicJwk: Jwk) => Promise<string>;
type JwsSignFn = (privateJwk: Jwk, payload: Uint8Array) => Promise<string>;
type JwsVerifyFn = (publicJwk: Jwk, jws: string) => Promise<Uint8Array>;
type JwtSignFn = (privateJwk: Jwk, claims: Claims) => Promise<string>;
type JwtVerifyFn = (
  publicJwk: Jwk,
  jwt: string,
  expected: Expected,
) => Promise<Claims>;

async function importBundle<T>(
  files: BundleFiles,
  lib: JoseLib,
  role: JoseRole,
): Promise<T> {
  const file = files[lib.id]?.[role];
  if (file === undefined) {
    throw new Error(`no ${role} bundle for ${lib.id}`);
  }
  const mod = (await import(pathToFileURL(file).href)) as Record<
    string,
    unknown
  >;
  const name = exportOf(role);
  if (typeof mod[name] !== "function") {
    throw new Error(`${file} does not export ${name}()`);
  }
  return mod[name] as T;
}

const equal = (a: Uint8Array, b: Uint8Array): boolean =>
  Buffer.compare(a, b) === 0;

/** The members of an object in the order of their names, as JSON. */
const canonical = (value: object): string =>
  JSON.stringify(Object.entries(value).sort(([a], [b]) => a < b ? -1 : 1));

/** Whether the promise rejects. */
const rejects = (promise: Promise<unknown>): Promise<boolean> =>
  promise.then(() => false, () => true);

/** A JWK of its own for each application, which may freeze the one it is given. */
const copy = (jwk: Jwk): Jwk => ({ ...jwk });

export async function verifyJose(
  suite: JoseSuite,
  files: BundleFiles,
): Promise<void> {
  const has = (role: JoseRole) =>
    JOSE_LIBS.filter((lib) => lib.roles.includes(role));
  const seed = crypto.getRandomValues(new Uint8Array(suite.seedSize));

  // A key pair of each library which has a keygen bundle.
  const pairs: [JoseLib, KeyPair][] = [];
  for (const lib of has("keygen")) {
    const keygen = await importBundle<KeygenFn>(files, lib, "keygen");
    const keys = await keygen(seed);
    for (const jwk of [keys.publicJwk, keys.privateJwk]) {
      if (jwk.kty !== "AKP" || jwk.alg !== suite.alg) {
        throw new Error(`${suite.id}: ${lib.id}: not a JWK of ${suite.alg}`);
      }
    }
    if (keys.publicJwk.priv !== undefined) {
      throw new Error(`${suite.id}: ${lib.id}: private key in the public JWK`);
    }
    if (lib.derivesKeys && canonical(await keygen(seed)) !== canonical(keys)) {
      throw new Error(`${suite.id}: ${lib.id}: key pair mismatch`);
    }
    pairs.push([lib, keys]);
  }

  const payload = new TextEncoder().encode("hello bundle size bench");
  const expected: Expected = {
    issuer: "https://issuer.example",
    audience: "https://app.example",
  };
  const now = Math.floor(Date.now() / 1000);
  const claims: Claims = {
    iss: expected.issuer,
    sub: "alice",
    aud: expected.audience,
    iat: now,
    exp: now + 3600,
  };

  for (const [owner, { publicJwk, privateJwk }] of pairs) {
    const origin = `${suite.id}: key pair of ${owner.id}`;

    let thumbprint: string | undefined;
    for (const lib of has("thumbprint")) {
      const fn = await importBundle<ThumbprintFn>(files, lib, "thumbprint");
      const got = await fn(copy(publicJwk));
      thumbprint ??= got;
      // SHA-256, in base64url.
      if (!/^[\w-]{43}$/.test(got) || got !== thumbprint) {
        throw new Error(`${origin}: ${lib.id}: JWK Thumbprint mismatch`);
      }
    }

    for (const signer of has("jws-sign")) {
      const sign = await importBundle<JwsSignFn>(files, signer, "jws-sign");
      const jws = await sign(copy(privateJwk), payload);
      // The JWS with a payload which is three octets longer.
      const parts = jws.split(".");
      parts[1] = `AAAA${parts[1]}`;
      const forged = parts.join(".");
      for (const verifier of has("jws-verify")) {
        const verify = await importBundle<JwsVerifyFn>(
          files,
          verifier,
          "jws-verify",
        );
        const label = `${origin}: JWS: ${signer.id} -> ${verifier.id}`;
        if (!equal(await verify(copy(publicJwk), jws), payload)) {
          throw new Error(`${label}: payload mismatch`);
        }
        if (!await rejects(verify(copy(publicJwk), forged))) {
          throw new Error(`${label}: JWS accepted with another payload`);
        }
      }
    }

    for (const signer of has("jwt-sign")) {
      const sign = await importBundle<JwtSignFn>(files, signer, "jwt-sign");
      const jwt = await sign(copy(privateJwk), { ...claims });
      for (const verifier of has("jwt-verify")) {
        const verify = await importBundle<JwtVerifyFn>(
          files,
          verifier,
          "jwt-verify",
        );
        const label = `${origin}: JWT: ${signer.id} -> ${verifier.id}`;
        const got = await verify(copy(publicJwk), jwt, expected);
        if (canonical(got) !== canonical(claims)) {
          throw new Error(`${label}: claims mismatch`);
        }
        const other = { ...expected, audience: `${expected.audience}/` };
        if (!await rejects(verify(copy(publicJwk), jwt, other))) {
          throw new Error(`${label}: JWT accepted for another audience`);
        }
      }
    }
  }
}
