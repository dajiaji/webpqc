/**
 * The libraries of the JOSE suites, and the "typical application" entry point
 * source generated for each of them.
 *
 * Each application does one operation with one algorithm, takes and gives
 * keys as JWKs of the key type "AKP" (RFC 9964), and exports the operation as
 * an async function named after the role ({@link exportOf}):
 *
 * - keygen:     derive a key pair from a seed (or, if the library cannot,
 *               generate one), and export it as a public and a private JWK
 * - thumbprint: compute the JWK Thumbprint (RFC 7638) of a public JWK
 * - jws-sign:   sign a JWS of a payload with a private JWK
 * - jws-verify: verify a JWS with a public JWK, and return its payload
 * - jwt-sign:   sign a JWT of claims with a private JWK
 * - jwt-verify: verify a JWT with a public JWK, check "typ", "iss", "aud"
 *               and the times of its claims, and return them
 *
 * The libraries:
 *
 * - `@webpqc`: `@webpqc/jose` with the signers and the verifiers of the
 *   package of the algorithm (`@webpqc/mldsa`), which the bundles include,
 *   so that they run where the runtime does not have the algorithm.
 * - `@webpqc/jose`: `@webpqc/jose` alone, with a key of the Web Cryptography
 *   API as the signer and the verifier. Like `jose`, it needs a runtime
 *   which has the algorithm: this is what compares with it. It has no
 *   application for the roles which sign and verify nothing.
 * - `jose`: panva/jose, which signs and verifies with the Web Cryptography
 *   API. A JWK is given to it as it is, which bundles less than its
 *   `importJWK()`.
 */

import type { LibId } from "./libs.ts";
import { JOSE_ROLES } from "./suites.ts";
import type { JoseRole, JoseSuite } from "./suites.ts";

export interface JoseLib {
  readonly id: LibId;
  /**
   * Whether the keygen application derives the key pair from the seed it is
   * given. Otherwise it generates a random one.
   */
  readonly derivesKeys: boolean;
  /** The roles which the library has an application for. */
  readonly roles: readonly JoseRole[];
  /** Generates the ESM source of the application entry point. */
  entry(suite: JoseSuite, role: JoseRole): string;
  /** Packages the application depends on for the suite. */
  packages(suite: JoseSuite): string[];
}

/** The name of the function which the application of the role exports. */
export const exportOf = (role: JoseRole): string =>
  role.replace(/-(.)/, (_, c: string) => c.toUpperCase());

const webpqc: JoseLib = {
  id: "@webpqc",
  derivesKeys: true,
  roles: JOSE_ROLES,
  packages: (suite) => ["@webpqc/jose", suite.pkg],
  entry(suite, role) {
    const c = suite.constant;
    const prefix = "mlDsa" + suite.alg.slice("ML-DSA-".length);
    const keyGen = prefix + "KeyGen";
    const sign = prefix + "Sign";
    const verify = prefix + "Verify";
    // The keys are octets in the package of the algorithm, which `@webpqc/jose`
    // encodes to JWKs and decodes from them. A signer holds a private key,
    // and a verifier a public key.
    const app: Record<JoseRole, [jose: string[], alg: string[], body: string]> =
      {
        keygen: [
          ["exportPrivateJwk", "exportPublicJwk"],
          [suite.deriveKeyPair, keyGen],
          `export async function keygen(seed) {
  const [pk, sk] = await ${suite.deriveKeyPair}(seed, { fallback: ${keyGen} });
  return {
    publicJwk: exportPublicJwk(${c}, pk),
    privateJwk: exportPrivateJwk(${c}, pk, sk),
  };
}`,
        ],
        thumbprint: [
          ["calculateJwkThumbprint", "importPublicJwk"],
          [],
          `export async function thumbprint(publicJwk) {
  return await calculateJwkThumbprint(${c}, importPublicJwk(${c}, publicJwk));
}`,
        ],
        "jws-sign": [
          ["importPrivateJwk", "signJws"],
          [suite.createSigner, sign],
          `export async function jwsSign(privateJwk, payload) {
  const signer = await ${suite.createSigner}(importPrivateJwk(${c}, privateJwk), { fallback: ${sign} });
  return await signJws(signer, payload);
}`,
        ],
        "jws-verify": [
          ["importPublicJwk", "verifyJws"],
          [suite.createVerifier, verify],
          `export async function jwsVerify(publicJwk, jws) {
  const verifier = await ${suite.createVerifier}(importPublicJwk(${c}, publicJwk), { fallback: ${verify} });
  return (await verifyJws(verifier, jws)).payload;
}`,
        ],
        "jwt-sign": [
          ["importPrivateJwk", "signJwt"],
          [suite.createSigner, sign],
          `export async function jwtSign(privateJwk, claims) {
  const signer = await ${suite.createSigner}(importPrivateJwk(${c}, privateJwk), { fallback: ${sign} });
  return await signJwt(signer, claims, { header: { typ: "JWT" } });
}`,
        ],
        "jwt-verify": [
          ["importPublicJwk", "verifyJwt"],
          [suite.createVerifier, verify],
          `export async function jwtVerify(publicJwk, jwt, { issuer, audience }) {
  const verifier = await ${suite.createVerifier}(importPublicJwk(${c}, publicJwk), { fallback: ${verify} });
  return (await verifyJwt(verifier, jwt, { typ: "JWT", issuer, audience })).claims;
}`,
        ],
      };
    const [jose, alg, body] = app[role];
    return `import { ${[...jose, c].join(", ")} } from "@webpqc/jose";
${
      alg.length > 0
        ? `import { ${alg.join(", ")} } from "${suite.pkg}";\n`
        : ""
    }${body}
`;
  },
};

/**
 * `@webpqc/jose` signs and verifies with anything which has `alg` and
 * `sign(msg)`, or `alg` and `verify(sig, msg)`: here a key which the Web
 * Cryptography API imports from the JWK, so `@webpqc/jose` neither decodes the
 * JWK, nor needs the package of the algorithm.
 */
const webpqcJose: JoseLib = {
  id: "@webpqc/jose",
  derivesKeys: false,
  roles: ["jws-sign", "jws-verify", "jwt-sign", "jwt-verify"],
  packages: () => ["@webpqc/jose"],
  entry(suite, role) {
    const alg = JSON.stringify(suite.alg);
    const signer =
      `  const key = await crypto.subtle.importKey("jwk", privateJwk, ALG, false, ["sign"]);
  const signer = {
    alg: ALG,
    sign: async (msg) => new Uint8Array(await crypto.subtle.sign(ALG, key, msg)),
  };`;
    const verifier =
      `  const key = await crypto.subtle.importKey("jwk", publicJwk, ALG, false, ["verify"]);
  const verifier = {
    alg: ALG,
    verify: (sig, msg) => crypto.subtle.verify(ALG, key, sig, msg),
  };`;
    const app: Partial<Record<JoseRole, [name: string, body: string]>> = {
      "jws-sign": [
        "signJws",
        `export async function jwsSign(privateJwk, payload) {
${signer}
  return await signJws(signer, payload);
}`,
      ],
      "jws-verify": [
        "verifyJws",
        `export async function jwsVerify(publicJwk, jws) {
${verifier}
  return (await verifyJws(verifier, jws)).payload;
}`,
      ],
      "jwt-sign": [
        "signJwt",
        `export async function jwtSign(privateJwk, claims) {
${signer}
  return await signJwt(signer, claims, { header: { typ: "JWT" } });
}`,
      ],
      "jwt-verify": [
        "verifyJwt",
        `export async function jwtVerify(publicJwk, jwt, { issuer, audience }) {
${verifier}
  return (await verifyJwt(verifier, jwt, { typ: "JWT", issuer, audience })).claims;
}`,
      ],
    };
    const found = app[role];
    if (found === undefined) {
      throw new Error(`${suite.id}: no ${role} application of @webpqc/jose`);
    }
    const [name, body] = found;
    return `import { ${name} } from "@webpqc/jose";
const ALG = ${alg};
${body}
`;
  },
};

const panva: JoseLib = {
  id: "jose",
  // It imports a seed only with the public key, as a JWK.
  derivesKeys: false,
  roles: JOSE_ROLES,
  packages: () => ["jose"],
  entry(suite, role) {
    const alg = JSON.stringify(suite.alg);
    const app: Record<JoseRole, [imports: string[], body: string]> = {
      keygen: [
        ["exportJWK", "generateKeyPair"],
        `export async function keygen() {
  const { publicKey, privateKey } = await generateKeyPair(${alg}, { extractable: true });
  return {
    publicJwk: await exportJWK(publicKey),
    privateJwk: await exportJWK(privateKey),
  };
}`,
      ],
      thumbprint: [
        ["calculateJwkThumbprint"],
        `export async function thumbprint(publicJwk) {
  return await calculateJwkThumbprint(publicJwk);
}`,
      ],
      "jws-sign": [
        ["CompactSign"],
        `export async function jwsSign(privateJwk, payload) {
  return await new CompactSign(payload)
    .setProtectedHeader({ alg: ${alg} })
    .sign(privateJwk);
}`,
      ],
      "jws-verify": [
        ["compactVerify"],
        `export async function jwsVerify(publicJwk, jws) {
  return (await compactVerify(jws, publicJwk)).payload;
}`,
      ],
      "jwt-sign": [
        ["SignJWT"],
        `export async function jwtSign(privateJwk, claims) {
  return await new SignJWT(claims)
    .setProtectedHeader({ alg: ${alg}, typ: "JWT" })
    .sign(privateJwk);
}`,
      ],
      "jwt-verify": [
        ["jwtVerify as verify"],
        `export async function jwtVerify(publicJwk, jwt, { issuer, audience }) {
  return (await verify(jwt, publicJwk, { typ: "JWT", issuer, audience })).payload;
}`,
      ],
    };
    const [imports, body] = app[role];
    return `import { ${imports.join(", ")} } from "jose";
${body}
`;
  },
};

/** `@webpqc` first: the others are compared with it. */
export const JOSE_LIBS: readonly JoseLib[] = [webpqc, webpqcJose, panva];
