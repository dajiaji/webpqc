// The keys of the other packages of the repository as JWKs, and their
// signatures as JWSs. It is not one of the tests which dnt runs on Node.js
// (test/*.test.ts), as they must not import anything out of the package.

import { assertEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import * as ml from "@webpqc/mldsa";
import {
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  createMlKem512Decapsulator,
  createMlKem512Encapsulator,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
  generateMlKem1024KeyPair,
  generateMlKem512KeyPair,
  generateMlKem768KeyPair,
} from "@webpqc/mlkem";
import * as slh from "@webpqc/slhdsa";

import {
  type AkpAlgorithm,
  calculateJwkThumbprint,
  decodeJwsHeader,
  exportPrivateJwk,
  exportPublicJwk,
  importKeyPairJwk,
  importPrivateJwk,
  importPublicJwk,
  JoseError,
  type JwsVerifier,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  ML_KEM_1024,
  ML_KEM_512,
  ML_KEM_768,
  signJws,
  signJwt,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
  verifyJws,
  verifyJwt,
} from "../../mod.ts";
import {
  ALGORITHMS,
  hexToBytes,
  referenceEncode,
  SIGNATURE_ALGORITHMS,
} from "../utils.ts";
import { RFC9964_EXAMPLES, RFC9964_PAYLOAD } from "../vectors/rfc9964.ts";

// Exercise the same application code with and without native support.
const createMlDsa44Signer = (sk: Uint8Array) =>
  ml.createMlDsa44Signer(sk, { fallback: ml.mlDsa44Sign });
const createMlDsa44Verifier = (
  pk: Uint8Array,
  opts?: { forceFallback?: boolean },
) => ml.createMlDsa44Verifier(pk, { fallback: ml.mlDsa44Verify, ...opts });
const createMlDsa65Signer = (sk: Uint8Array) =>
  ml.createMlDsa65Signer(sk, { fallback: ml.mlDsa65Sign });
const createMlDsa65Verifier = (
  pk: Uint8Array,
  opts?: { forceFallback?: boolean },
) => ml.createMlDsa65Verifier(pk, { fallback: ml.mlDsa65Verify, ...opts });
const createMlDsa87Signer = (sk: Uint8Array) =>
  ml.createMlDsa87Signer(sk, { fallback: ml.mlDsa87Sign });
const createMlDsa87Verifier = (
  pk: Uint8Array,
  opts?: { forceFallback?: boolean },
) => ml.createMlDsa87Verifier(pk, { fallback: ml.mlDsa87Verify, ...opts });
const deriveMlDsa44KeyPair = (seed: Uint8Array) =>
  ml.deriveMlDsa44KeyPair(seed, { fallback: ml.mlDsa44KeyGen });
const deriveMlDsa65KeyPair = (seed: Uint8Array) =>
  ml.deriveMlDsa65KeyPair(seed, { fallback: ml.mlDsa65KeyGen });
const deriveMlDsa87KeyPair = (seed: Uint8Array) =>
  ml.deriveMlDsa87KeyPair(seed, { fallback: ml.mlDsa87KeyGen });
const generateMlDsa44KeyPair = () =>
  ml.generateMlDsa44KeyPair({ fallback: ml.mlDsa44KeyGen });
const generateMlDsa65KeyPair = () =>
  ml.generateMlDsa65KeyPair({ fallback: ml.mlDsa65KeyGen });
const generateMlDsa87KeyPair = () =>
  ml.generateMlDsa87KeyPair({ fallback: ml.mlDsa87KeyGen });
const createSlhDsaShake128fSigner = (sk: Uint8Array) =>
  slh.createSlhDsaShake128fSigner(sk, { fallback: slh.slhDsaShake128fSign });
const createSlhDsaShake128fVerifier = (
  pk: Uint8Array,
  opts?: { forceFallback?: boolean },
) =>
  slh.createSlhDsaShake128fVerifier(pk, {
    fallback: slh.slhDsaShake128fVerify,
    ...opts,
  });
const createSlhDsaShake128sSigner = (sk: Uint8Array) =>
  slh.createSlhDsaShake128sSigner(sk, { fallback: slh.slhDsaShake128sSign });
const createSlhDsaShake128sVerifier = (
  pk: Uint8Array,
  opts?: { forceFallback?: boolean },
) =>
  slh.createSlhDsaShake128sVerifier(pk, {
    fallback: slh.slhDsaShake128sVerify,
    ...opts,
  });
const createSlhDsaShake192fSigner = (sk: Uint8Array) =>
  slh.createSlhDsaShake192fSigner(sk, { fallback: slh.slhDsaShake192fSign });
const createSlhDsaShake192fVerifier = (
  pk: Uint8Array,
  opts?: { forceFallback?: boolean },
) =>
  slh.createSlhDsaShake192fVerifier(pk, {
    fallback: slh.slhDsaShake192fVerify,
    ...opts,
  });
const createSlhDsaShake192sSigner = (sk: Uint8Array) =>
  slh.createSlhDsaShake192sSigner(sk, { fallback: slh.slhDsaShake192sSign });
const createSlhDsaShake192sVerifier = (
  pk: Uint8Array,
  opts?: { forceFallback?: boolean },
) =>
  slh.createSlhDsaShake192sVerifier(pk, {
    fallback: slh.slhDsaShake192sVerify,
    ...opts,
  });
const createSlhDsaShake256fSigner = (sk: Uint8Array) =>
  slh.createSlhDsaShake256fSigner(sk, { fallback: slh.slhDsaShake256fSign });
const createSlhDsaShake256fVerifier = (
  pk: Uint8Array,
  opts?: { forceFallback?: boolean },
) =>
  slh.createSlhDsaShake256fVerifier(pk, {
    fallback: slh.slhDsaShake256fVerify,
    ...opts,
  });
const createSlhDsaShake256sSigner = (sk: Uint8Array) =>
  slh.createSlhDsaShake256sSigner(sk, { fallback: slh.slhDsaShake256sSign });
const createSlhDsaShake256sVerifier = (
  pk: Uint8Array,
  opts?: { forceFallback?: boolean },
) =>
  slh.createSlhDsaShake256sVerifier(pk, {
    fallback: slh.slhDsaShake256sVerify,
    ...opts,
  });
const generateSlhDsaShake128fKeyPair = () =>
  slh.generateSlhDsaShake128fKeyPair({ fallback: slh.slhDsaShake128fKeyGen });
const generateSlhDsaShake128sKeyPair = () =>
  slh.generateSlhDsaShake128sKeyPair({ fallback: slh.slhDsaShake128sKeyGen });
const generateSlhDsaShake192fKeyPair = () =>
  slh.generateSlhDsaShake192fKeyPair({ fallback: slh.slhDsaShake192fKeyGen });
const generateSlhDsaShake192sKeyPair = () =>
  slh.generateSlhDsaShake192sKeyPair({ fallback: slh.slhDsaShake192sKeyGen });
const generateSlhDsaShake256fKeyPair = () =>
  slh.generateSlhDsaShake256fKeyPair({ fallback: slh.slhDsaShake256fKeyGen });
const generateSlhDsaShake256sKeyPair = () =>
  slh.generateSlhDsaShake256sKeyPair({ fallback: slh.slhDsaShake256sKeyGen });

type KeyPair = [Uint8Array, Uint8Array];

const msg = new TextEncoder().encode("hello world");

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

/** A JWK as another party gets it. */
const transfer = (jwk: unknown): unknown => JSON.parse(JSON.stringify(jwk));

/** The function of each algorithm which generates a key pair. */
const GENERATORS: [AkpAlgorithm, () => Promise<KeyPair>][] = [
  [ML_DSA_44, generateMlDsa44KeyPair],
  [ML_DSA_65, generateMlDsa65KeyPair],
  [ML_DSA_87, generateMlDsa87KeyPair],
  [ML_KEM_512, generateMlKem512KeyPair],
  [ML_KEM_768, generateMlKem768KeyPair],
  [ML_KEM_1024, generateMlKem1024KeyPair],
  [SLH_DSA_SHAKE_128S, generateSlhDsaShake128sKeyPair],
  [SLH_DSA_SHAKE_128F, generateSlhDsaShake128fKeyPair],
  [SLH_DSA_SHAKE_192S, generateSlhDsaShake192sKeyPair],
  [SLH_DSA_SHAKE_192F, generateSlhDsaShake192fKeyPair],
  [SLH_DSA_SHAKE_256S, generateSlhDsaShake256sKeyPair],
  [SLH_DSA_SHAKE_256F, generateSlhDsaShake256fKeyPair],
];

describe("The keys of the packages of webpqc", () => {
  it("should have a generator for each of the algorithms", () => {
    assertEquals(
      GENERATORS.map(([alg]) => alg),
      ALGORITHMS.map(({ alg }) => alg),
    );
  });

  GENERATORS.forEach(([alg, generateKeyPair]) =>
    describe(alg.alg, () => {
      it("should have the sizes of the algorithm, and be kept by a JWK", async () => {
        const [pk, sk] = await generateKeyPair();
        assertEquals(pk.length, alg.pubSize);
        assertEquals(sk.length, alg.privSize);

        const publicJwk = transfer(exportPublicJwk(alg, pk));
        assertEquals(importPublicJwk(alg, publicJwk), pk);

        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        assertEquals(importPrivateJwk(alg, privateJwk), sk);
      });
    })
  );

  describe("ML-DSA", () => {
    for (
      const [alg, generateKeyPair, createSigner, createVerifier] of [
        [
          ML_DSA_44,
          generateMlDsa44KeyPair,
          createMlDsa44Signer,
          createMlDsa44Verifier,
        ],
        [
          ML_DSA_65,
          generateMlDsa65KeyPair,
          createMlDsa65Signer,
          createMlDsa65Verifier,
        ],
        [
          ML_DSA_87,
          generateMlDsa87KeyPair,
          createMlDsa87Signer,
          createMlDsa87Verifier,
        ],
      ] as const
    ) {
      it(`should sign and verify with the keys of JWKs (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        const publicJwk = transfer({
          ...exportPublicJwk(alg, pk),
          kid: await calculateJwkThumbprint(alg, pk),
        });

        const seed = importPrivateJwk(alg, privateJwk);
        const signer = await createSigner(seed);
        const sig = await signer.sign(msg);
        signer.destroy();

        const verifier = await createVerifier(
          importPublicJwk(alg, publicJwk),
        );
        assertEquals(await verifier.verify(sig, msg), true);
      });
    }

    it("should give the private key which the public key is derived from", async () => {
      // The public key of a private key is the one which the algorithm
      // derives from it, whatever "pub" of the JWK is.
      const [pk, sk] = await generateMlDsa65KeyPair();
      const [other] = await generateMlDsa65KeyPair();
      for (const pub of [pk, other]) {
        const jwk = transfer(exportPrivateJwk(ML_DSA_65, pub, sk));
        const seed = importPrivateJwk(ML_DSA_65, jwk);
        assertEquals((await deriveMlDsa65KeyPair(seed))[0], pk);
      }
    });

    it("should derive the public keys of RFC 9964 from the seed", async () => {
      const derive = [
        deriveMlDsa44KeyPair,
        deriveMlDsa65KeyPair,
        deriveMlDsa87KeyPair,
      ];
      const algs = [ML_DSA_44, ML_DSA_65, ML_DSA_87];
      for (let i = 0; i < RFC9964_EXAMPLES.length; i++) {
        const example = RFC9964_EXAMPLES[i];
        const [pk, sk] = await derive[i](hexToBytes(example.priv));
        assertEquals({ ...exportPrivateJwk(algs[i], pk, sk) }, {
          kty: example.jwk.kty,
          alg: example.jwk.alg,
          pub: example.jwk.pub,
          priv: example.jwk.priv,
        });
        assertEquals(
          await calculateJwkThumbprint(algs[i], pk),
          example.jwk.kid,
        );
      }
    });
  });

  describe("ML-KEM", () => {
    for (
      const [alg, generateKeyPair, createEncapsulator, createDecapsulator] of [
        [
          ML_KEM_512,
          generateMlKem512KeyPair,
          createMlKem512Encapsulator,
          createMlKem512Decapsulator,
        ],
        [
          ML_KEM_768,
          generateMlKem768KeyPair,
          createMlKem768Encapsulator,
          createMlKem768Decapsulator,
        ],
        [
          ML_KEM_1024,
          generateMlKem1024KeyPair,
          createMlKem1024Encapsulator,
          createMlKem1024Decapsulator,
        ],
      ] as const
    ) {
      it(`should encapsulate and decapsulate with the keys of JWKs (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        const publicJwk = transfer(exportPublicJwk(alg, pk));

        const encapsulator = await createEncapsulator(
          importPublicJwk(alg, publicJwk),
        );
        const [ct, ss] = await encapsulator.encap();

        const seed = importPrivateJwk(alg, privateJwk);
        const decapsulator = await createDecapsulator(seed);
        assertEquals(await decapsulator.decap(ct), ss);
        decapsulator.destroy();
      });
    }
  });

  describe("ML-KEM-768", () => {
    it("should give the private key which the public key is derived from", async () => {
      const [pk, sk] = await generateMlKem768KeyPair();
      const [other] = await generateMlKem768KeyPair();
      for (const pub of [pk, other]) {
        const jwk = transfer(exportPrivateJwk(ML_KEM_768, pub, sk));
        const seed = importPrivateJwk(ML_KEM_768, jwk);
        assertEquals((await deriveMlKem768KeyPair(seed))[0], pk);
      }
    });
  });

  describe("importKeyPairJwk", () => {
    const CASES: [
      AkpAlgorithm,
      () => Promise<KeyPair>,
      (sk: Uint8Array) => Promise<KeyPair>,
    ][] = [
      [ML_DSA_65, generateMlDsa65KeyPair, deriveMlDsa65KeyPair],
      [ML_KEM_768, generateMlKem768KeyPair, deriveMlKem768KeyPair],
      // The seed of SLH-DSA is the first three quarters of the private key.
      [
        SLH_DSA_SHAKE_128F,
        generateSlhDsaShake128fKeyPair,
        (sk) => slh.deriveSlhDsaShake128fKeyPair(sk.subarray(0, 48)),
      ],
    ];

    for (const [alg, generateKeyPair, deriveKeyPair] of CASES) {
      it(`should give the key pair of a JWK of one (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const jwk = transfer(exportPrivateJwk(alg, pk, sk));
        assertEquals(await importKeyPairJwk(alg, jwk, deriveKeyPair), [pk, sk]);
      });

      it(`should throw for a JWK of the public key of another key pair (${alg.alg})`, async () => {
        const [, sk] = await generateKeyPair();
        const [other] = await generateKeyPair();
        const jwk = transfer(exportPrivateJwk(alg, other, sk));
        await assertRejects(
          () => importKeyPairJwk(alg, jwk, deriveKeyPair),
          JoseError,
          '"pub" must be the public key of "priv"',
        );
      });
    }

    it("should throw for a private key of SLH-DSA with PK.root of another one", async () => {
      // "pub" is the half of "priv" which the seed does not tell: both are of
      // another key pair, which the seed derives no PK.root of.
      const [pk, sk] = await generateSlhDsaShake128fKeyPair();
      const forged = sk.slice();
      forged.set(pk.map((b) => b ^ 1).subarray(16), 48);
      const pub = pk.slice();
      pub.set(forged.subarray(48), 16);
      const jwk = transfer(exportPrivateJwk(SLH_DSA_SHAKE_128F, pub, forged));
      await assertRejects(
        () =>
          importKeyPairJwk(
            SLH_DSA_SHAKE_128F,
            jwk,
            (sk) => slh.deriveSlhDsaShake128fKeyPair(sk.subarray(0, 48)),
          ),
        JoseError,
        '"pub" must be the public key of "priv"',
      );
    });
  });

  describe("SLH-DSA", () => {
    it("should sign and verify with the keys of JWKs (SLH-DSA-SHAKE-128f)", async () => {
      const alg = SLH_DSA_SHAKE_128F;
      const [pk, sk] = await generateSlhDsaShake128fKeyPair();
      const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
      const publicJwk = transfer(exportPublicJwk(alg, pk));

      const privateKey = importPrivateJwk(alg, privateJwk);
      const signer = await createSlhDsaShake128fSigner(privateKey);
      const sig = await signer.sign(msg);
      signer.destroy();

      const verifier = await createSlhDsaShake128fVerifier(
        importPublicJwk(alg, publicJwk),
      );
      assertEquals(await verifier.verify(sig, msg), true);
    });
  });

  describe("JWS", () => {
    const ML_DSA = [
      [
        ML_DSA_44,
        generateMlDsa44KeyPair,
        createMlDsa44Signer,
        createMlDsa44Verifier,
      ],
      [
        ML_DSA_65,
        generateMlDsa65KeyPair,
        createMlDsa65Signer,
        createMlDsa65Verifier,
      ],
      [
        ML_DSA_87,
        generateMlDsa87KeyPair,
        createMlDsa87Signer,
        createMlDsa87Verifier,
      ],
    ] as const;

    const SLH_DSA = [
      [
        SLH_DSA_SHAKE_128S,
        generateSlhDsaShake128sKeyPair,
        createSlhDsaShake128sSigner,
        createSlhDsaShake128sVerifier,
      ],
      [
        SLH_DSA_SHAKE_128F,
        generateSlhDsaShake128fKeyPair,
        createSlhDsaShake128fSigner,
        createSlhDsaShake128fVerifier,
      ],
      [
        SLH_DSA_SHAKE_192S,
        generateSlhDsaShake192sKeyPair,
        createSlhDsaShake192sSigner,
        createSlhDsaShake192sVerifier,
      ],
      [
        SLH_DSA_SHAKE_192F,
        generateSlhDsaShake192fKeyPair,
        createSlhDsaShake192fSigner,
        createSlhDsaShake192fVerifier,
      ],
      [
        SLH_DSA_SHAKE_256S,
        generateSlhDsaShake256sKeyPair,
        createSlhDsaShake256sSigner,
        createSlhDsaShake256sVerifier,
      ],
      [
        SLH_DSA_SHAKE_256F,
        generateSlhDsaShake256fKeyPair,
        createSlhDsaShake256fSigner,
        createSlhDsaShake256fVerifier,
      ],
    ] as const;

    /** The size of a signature of an algorithm, in octets. */
    const sigSizeOf = (name: string): number =>
      SIGNATURE_ALGORITHMS.find((a) => a.name === name)!.sigSize;

    /**
     * The JWS Signing Input of the payload `msg` under a header which has
     * "alg" alone.
     */
    const signingInputOf = (name: string): string =>
      `${referenceEncode(utf8(JSON.stringify({ alg: name })))}.${
        referenceEncode(msg)
      }`;

    /**
     * Checks that a verifier takes the signature of a JWS Signing Input, and
     * nothing which is not one of it: no signature at all, an octet less or
     * more at the end of it, where what reads a signature of its size would
     * stop, or its size alone, of zeros or of ones.
     */
    async function assertSignatureAloneVerified(
      verifier: JwsVerifier,
      input: string,
      sig: Uint8Array,
    ): Promise<void> {
      const jwsOf = (s: Uint8Array): string => `${input}.${referenceEncode(s)}`;
      assertEquals((await verifyJws(verifier, jwsOf(sig))).payload, msg);
      const longer = new Uint8Array(sig.length + 1);
      longer.set(sig);
      for (
        const s of [
          new Uint8Array(0),
          sig.subarray(0, sig.length - 1),
          longer,
          new Uint8Array(sig.length),
          new Uint8Array(sig.length).fill(0xff),
        ]
      ) {
        await assertRejects(
          () => verifyJws(verifier, jwsOf(s)),
          JoseError,
          "the signature is not valid",
        );
      }
    }

    it("should have signers and verifiers of the algorithms of the JWKs", async () => {
      // "alg" of a JWS is the one of the signer, and "alg" of a JWK the one
      // of the algorithm of this package: they are the same, so the key of a
      // JWK signs and verifies the JWSs of its algorithm. The keys are not
      // generated here, which takes time: any octets of the sizes will do.
      assertEquals(
        [...ML_DSA, ...SLH_DSA].map(([alg]) => alg.alg),
        SIGNATURE_ALGORITHMS.map(({ name }) => name),
      );
      for (const [alg, , createSigner, createVerifier] of ML_DSA) {
        const signer = await createSigner(new Uint8Array(alg.privSize));
        assertEquals(signer.alg, alg.alg);
        signer.destroy();
        const verifier = await createVerifier(new Uint8Array(alg.pubSize));
        assertEquals(verifier.alg, alg.alg);
      }
      for (const [alg, , createSigner, createVerifier] of SLH_DSA) {
        const signer = await createSigner(new Uint8Array(alg.privSize));
        assertEquals(signer.alg, alg.alg);
        signer.destroy();
        const verifier = await createVerifier(new Uint8Array(alg.pubSize));
        assertEquals(verifier.alg, alg.alg);
      }
    });

    for (const [alg, generateKeyPair, createSigner, createVerifier] of ML_DSA) {
      it(`should sign and verify with the keys of JWKs (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const kid = await calculateJwkThumbprint(alg, pk);
        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        const publicJwk = transfer({ ...exportPublicJwk(alg, pk), kid });

        // The signer is given as it is: it has the name of its algorithm.
        const signer = await createSigner(
          importPrivateJwk(alg, privateJwk),
        );
        const jws = await signJws(signer, msg, { header: { kid } });
        signer.destroy();

        // The header names the key, before the JWS is verified.
        assertEquals(decodeJwsHeader(jws), { alg: alg.alg, kid });

        // And so is the verifier.
        const verifier = await createVerifier(
          importPublicJwk(alg, publicJwk),
        );
        const verified = await verifyJws(verifier, jws);
        assertEquals(verified.header, { alg: alg.alg, kid });
        assertEquals(verified.payload, msg);

        // The signature has the size of the algorithm.
        assertEquals(
          jws.split(".")[2].length,
          Math.ceil(sigSizeOf(alg.alg) * 4 / 3),
        );
      });

      it(`should reject a JWS which is changed, or of another key (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const signer = await createSigner(sk);
        const jws = await signJws(signer, msg);
        signer.destroy();
        const verifier = await createVerifier(pk);
        const [header, payload, sig] = jws.split(".");

        for (
          const changed of [
            // "hello" for "hello world"
            `${header}.aGVsbG8.${sig}`,
            // another header, which is signed as well
            `${
              referenceEncode(
                new TextEncoder().encode(
                  JSON.stringify({ alg: alg.alg, kid: "k" }),
                ),
              )
            }.${payload}.${sig}`,
            // another signature
            `${header}.${payload}.${sig.slice(0, 100)}${
              sig[100] === "A" ? "B" : "A"
            }${sig.slice(101)}`,
            // a signature of another size, three octets less or more, or
            // none, which is the verifier's to reject
            `${header}.${payload}.${sig.slice(4)}`,
            `${header}.${payload}.AAAA${sig}`,
            `${header}.${payload}.`,
          ]
        ) {
          await assertRejects(
            () => verifyJws(verifier, changed),
            JoseError,
            "the signature is not valid",
          );
        }

        const [other] = await generateKeyPair();
        await assertRejects(
          async () => verifyJws(await createVerifier(other), jws),
          JoseError,
          "the signature is not valid",
        );
      });

      it(`should reject what is not a signature, of its size or not (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const signer = await createSigner(sk);
        const input = signingInputOf(alg.alg);
        const sig = await signer.sign(utf8(input));
        signer.destroy();
        assertEquals(sig.length, sigSizeOf(alg.alg));
        // By the verifier as it is by default, which may leave it to the Web
        // Cryptography API of the runtime, and by the one which verifies by
        // itself.
        for (const opts of [undefined, { forceFallback: true }]) {
          await assertSignatureAloneVerified(
            await createVerifier(pk, opts),
            input,
            sig,
          );
        }
      });
    }

    it("should verify the JWSs of RFC 9964", async () => {
      for (let i = 0; i < RFC9964_EXAMPLES.length; i++) {
        const [alg, , , createVerifier] = ML_DSA[i];
        const example = RFC9964_EXAMPLES[i];
        const { priv: _priv, ...publicJwk } = example.jwk;
        const verifier = await createVerifier(
          importPublicJwk(alg, publicJwk),
        );
        const verified = await verifyJws(verifier, example.jws);
        assertEquals(alg.alg, example.jwk.alg);
        assertEquals(verified.header, { alg: alg.alg, kid: example.jwk.kid });
        assertEquals(
          new TextDecoder().decode(verified.payload),
          RFC9964_PAYLOAD,
        );
      }
    });

    it("should sign the JWSs of RFC 9964", async () => {
      // They are signed with the deterministic variant of ML-DSA, whose
      // randomness is 32 zero octets, so they are what this package gives
      // for the key, the header and the payload, octet for octet.
      for (let i = 0; i < RFC9964_EXAMPLES.length; i++) {
        const [alg, , createSigner] = ML_DSA[i];
        const example = RFC9964_EXAMPLES[i];
        const signer = await createSigner(
          importPrivateJwk(alg, example.jwk),
        );
        const jws = await signJws(
          {
            alg: signer.alg,
            sign: (m) => signer.sign(m, { seed: new Uint8Array(32) }),
          },
          new TextEncoder().encode(RFC9964_PAYLOAD),
          { header: { kid: example.jwk.kid } },
        );
        signer.destroy();
        assertEquals(jws, example.jws);
      }
    });

    it("should not verify a JWS with a verifier of another parameter set", async () => {
      const [, sk] = await generateMlDsa44KeyPair();
      const signer = await createMlDsa44Signer(sk);
      const [pk65] = await generateMlDsa65KeyPair();
      const verifier65 = await createMlDsa65Verifier(pk65);

      // A JWS of ML-DSA-44 is not one of ML-DSA-65: the verifier is not
      // asked.
      const jws = await signJws(signer, msg);
      assertEquals(decodeJwsHeader(jws), { alg: "ML-DSA-44" });
      await assertRejects(
        () => verifyJws(verifier65, jws),
        JoseError,
        '"alg" must be "ML-DSA-65"',
      );

      // And a signature of ML-DSA-44 under the name of ML-DSA-65 is not one
      // which the verifier takes.
      const mislabeled = await signJws(
        { alg: "ML-DSA-65", sign: (m) => signer.sign(m) },
        msg,
      );
      signer.destroy();
      assertEquals(decodeJwsHeader(mislabeled), { alg: "ML-DSA-65" });
      await assertRejects(
        () => verifyJws(verifier65, mislabeled),
        JoseError,
        "the signature is not valid",
      );
    });

    it("should not take the public key for a secret of HMAC", async () => {
      // What lets a JWS choose its algorithm verifies one of "HS256" with
      // the key which it has, as the secret: the public key, which anyone
      // has.
      const [pk] = await generateMlDsa65KeyPair();
      const verifier = await createMlDsa65Verifier(pk);
      const key = await crypto.subtle.importKey(
        "raw",
        pk as Uint8Array<ArrayBuffer>,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      );
      const macOf = async (name: string): Promise<string> => {
        const input = signingInputOf(name);
        const mac = await crypto.subtle.sign(
          "HMAC",
          key,
          utf8(input) as Uint8Array<ArrayBuffer>,
        );
        return `${input}.${referenceEncode(new Uint8Array(mac))}`;
      };
      await assertRejects(
        async () => verifyJws(verifier, await macOf("HS256")),
        JoseError,
        '"alg" must be "ML-DSA-65"',
      );
      // Nor is the MAC a signature under the name of the algorithm.
      await assertRejects(
        async () => verifyJws(verifier, await macOf("ML-DSA-65")),
        JoseError,
        "the signature is not valid",
      );
    });

    it("should not verify with a key which the header has", async () => {
      // The header is whatever the one who made the JWS put in it: a key
      // of their own as "jwk", or where to get one as "jku", "x5u" and
      // "x5c", beside "kid" of the key which they have not. They are header
      // parameters as any other, which the function does not read: the key
      // is the one of the verifier.
      const [pk] = await generateMlDsa65KeyPair();
      const verifier = await createMlDsa65Verifier(pk);
      const [ownPk, ownSk] = await generateMlDsa65KeyPair();
      const params = {
        kid: await calculateJwkThumbprint(ML_DSA_65, pk),
        jwk: transfer(exportPublicJwk(ML_DSA_65, ownPk)),
        jku: "https://attacker.example/jwks.json",
        x5u: "https://attacker.example/cert.pem",
        x5c: ["MIIB"],
      };
      const signer = await createMlDsa65Signer(ownSk);
      const jws = await signJws(signer, msg, { header: params });
      signer.destroy();
      await assertRejects(
        () => verifyJws(verifier, jws),
        JoseError,
        "the signature is not valid",
      );
      // It is a JWS of the key which signed it, with the header as it is.
      const verified = await verifyJws(
        await createMlDsa65Verifier(ownPk),
        jws,
      );
      assertEquals(verified.header, { alg: "ML-DSA-65", ...params });
      assertEquals(verified.payload, msg);
    });

    it("should throw what the signer throws", async () => {
      const [, sk] = await generateMlDsa65KeyPair();
      const signer = await createMlDsa65Signer(sk);
      signer.destroy();
      await assertRejects(() => signJws(signer, msg), ml.MlDsaError);
    });

    // The parameter sets of SLH-DSA for small signatures (s) take seconds to
    // sign, so one of them is enough: the code is the same for all of them.
    const SIGNED_SLH_DSA = SLH_DSA.filter(([alg]) =>
      !/-(192|256)s$/.test(alg.alg)
    );

    for (
      const [alg, generateKeyPair, createSigner, createVerifier]
        of SIGNED_SLH_DSA
    ) {
      it(`should sign and verify with the keys of JWKs (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        const publicJwk = transfer(exportPublicJwk(alg, pk));

        const signer = await createSigner(
          importPrivateJwk(alg, privateJwk),
        );
        const jws = await signJws(signer, msg, { header: { typ: "t" } });
        signer.destroy();
        assertEquals(
          jws.split(".")[2].length,
          Math.ceil(sigSizeOf(alg.alg) * 4 / 3),
        );

        const verifier = await createVerifier(
          importPublicJwk(alg, publicJwk),
        );
        const verified = await verifyJws(verifier, jws);
        assertEquals(verified.header, { alg: alg.alg, typ: "t" });
        assertEquals(verified.payload, msg);

        const [header, , sig] = jws.split(".");
        await assertRejects(
          () => verifyJws(verifier, `${header}.aGVsbG8.${sig}`),
          JoseError,
          "the signature is not valid",
        );
      });
    }

    it("should not verify a JWS of SLH-DSA with a verifier of another parameter set", async () => {
      const [, sk] = await generateSlhDsaShake128fKeyPair();
      const signer = await createSlhDsaShake128fSigner(sk);
      const jws = await signJws(signer, msg);
      signer.destroy();
      // The keys of the two are of the same sizes.
      const [pk] = await generateSlhDsaShake128sKeyPair();
      await assertRejects(
        async () => verifyJws(await createSlhDsaShake128sVerifier(pk), jws),
        JoseError,
        '"alg" must be "SLH-DSA-SHAKE-128s"',
      );
    });

    it("should reject what is not a signature of SLH-DSA, of its size or not", async () => {
      // With one parameter set, which signs fast: the code is the same for
      // all of them.
      const alg = SLH_DSA_SHAKE_128F;
      const [pk, sk] = await generateSlhDsaShake128fKeyPair();
      const signer = await createSlhDsaShake128fSigner(sk);
      const input = signingInputOf(alg.alg);
      const sig = await signer.sign(utf8(input));
      signer.destroy();
      assertEquals(sig.length, sigSizeOf(alg.alg));
      // As for ML-DSA: by the Web Cryptography API of the runtime if the
      // verifier leaves it to it by default, and by the verifier itself.
      for (const opts of [undefined, { forceFallback: true }]) {
        await assertSignatureAloneVerified(
          await createSlhDsaShake128fVerifier(pk, opts),
          input,
          sig,
        );
      }
    });
  });

  describe("JWT", () => {
    it("should sign and verify the claims with the keys of a JWK of ML-DSA", async () => {
      const [pk, sk] = await generateMlDsa65KeyPair();
      const jwk = exportPrivateJwk(ML_DSA_65, pk, sk);
      const signer = await createMlDsa65Signer(
        importPrivateJwk(ML_DSA_65, jwk),
      );
      const now = Math.floor(Date.now() / 1000);
      const claims = { sub: "alice", aud: "app", iat: now, exp: now + 60 };
      const jwt = await signJwt(signer, claims, { header: { typ: "JWT" } });
      signer.destroy();

      const verifier = await createMlDsa65Verifier(
        importPublicJwk(ML_DSA_65, exportPublicJwk(ML_DSA_65, pk)),
      );
      assertEquals(
        await verifyJwt(verifier, jwt, {
          typ: "JWT",
          audience: "app",
          requiredClaims: ["exp"],
        }),
        { header: { alg: "ML-DSA-65", typ: "JWT" }, claims },
      );
      // Another key of the algorithm verifies no signature of the JWT.
      const [otherPk] = await generateMlDsa65KeyPair();
      await assertRejects(
        async () =>
          verifyJwt(await createMlDsa65Verifier(otherPk), jwt, {
            audience: "app",
          }),
        JoseError,
        "the signature is not valid",
      );
    });

    it("should sign and verify the claims with SLH-DSA", async () => {
      const [pk, sk] = await generateSlhDsaShake128fKeyPair();
      const signer = await createSlhDsaShake128fSigner(sk);
      const jwt = await signJwt(signer, { sub: "alice" });
      signer.destroy();
      const { header, claims } = await verifyJwt(
        await createSlhDsaShake128fVerifier(pk),
        jwt,
      );
      assertEquals(header, { alg: "SLH-DSA-SHAKE-128f" });
      assertEquals(claims, { sub: "alice" });
    });
  });
});
