import { createECDH } from "node:crypto";

import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import { HybridKemError, type X25519CreateOptions } from "../mod.ts";
import { original, restore, stub } from "./subtle.ts";
import {
  bytesToHex,
  hexToBytes,
  PQ_ENCAP_SEED_SIZE,
  PQ_SEED_SIZE,
  shake256,
  SUITES,
} from "./utils.ts";
import { loadVectors } from "./vectors.ts";

/** A curve, and what the specifications say about it. */
interface Curve {
  /** The name in the Web Cryptography API. */
  name: string;
  /** The name in Node.js. */
  nodeName: string;
  /** The order of the group (SP 800-186, Section 3.2.1), in hexadecimal. */
  order: string;
  /** The base point and twice it (the generator and 2G), in hexadecimal. */
  g: string;
  g2: string;
}

const CURVES: Record<string, Curve> = {
  "MLKEM768-P256": {
    name: "P-256",
    nodeName: "prime256v1",
    order: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    g: "04" +
      "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
      "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    g2: "04" +
      "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978" +
      "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
  },
  "MLKEM1024-P384": {
    name: "P-384",
    nodeName: "secp384r1",
    order: "ffffffffffffffffffffffffffffffffffffffffffffffff" +
      "c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    g: "04" +
      "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98" +
      "59f741e082542a385502f25dbf55296c3a545e3872760ab7" +
      "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c" +
      "e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
    g2: "04" +
      "08d999057ba3d2d969260045c55b97f089025959a6f434d6" +
      "51d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61" +
      "8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e" +
      "904e505f256ab4255ffd43e94d39e22d61501e700a940e80",
  },
};

const random = (size: number) => crypto.getRandomValues(new Uint8Array(size));

/** The scalar of an integer, as long as the order. */
function scalarOf(n: bigint, size: number): Uint8Array {
  return hexToBytes(n.toString(16).padStart(2 * size, "0"));
}

/** The octet strings one after another. */
function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

SUITES.slice(1).forEach((s) => {
  const curve = CURVES[s.name];
  const order = BigInt("0x" + curve.order);
  const size = s.tSkSize;
  const isEcdh = (name: string) => name === "ECDH";
  const NO_ECDH = `ECDH with ${curve.name} needs the Web Cryptography API`;

  /** A seed whose first scalar is the integer. */
  const seedOf = (n: bigint) => {
    const seed = random(s.tSeedSize);
    seed.set(scalarOf(n, size));
    return seed;
  };

  /** ECDH of another implementation: the one of Node.js. */
  const ecdh = (sk: Uint8Array) => {
    const e = createECDH(curve.nodeName);
    e.setPrivateKey(sk);
    return {
      publicKey: new Uint8Array(e.getPublicKey()),
      sharedSecret: (pk: Uint8Array) => new Uint8Array(e.computeSecret(pk)),
    };
  };

  describe(`ECDH with ${curve.name} as a component`, () => {
    afterEach(restore);

    it("should tell the hybrid KEM which it belongs to", () => {
      for (
        const fn of [s.deriveT, s.createTEncapsulator, s.createTDecapsulator]
      ) {
        // draft-irtf-cfrg-concrete-hybrid-kems-04, Sections 3 and 4
        assertEquals(fn.hybrid, {
          name: s.name,
          label: s.name,
          pqSeedSize: 64,
          pqPublicKeySize: s.pqPkSize,
          pqCiphertextSize: s.pqCtSize,
          pqEncapSeedSize: 32,
          tSeedSize: s.tSeedSize,
          tPublicKeySize: s.tPkSize,
        });
      }
    });

    for (const [what, opts] of Object.entries(s.options)) {
      describe(what, () => {
        it("should match the traditional part of the test vectors", async () => {
          const vectors = await loadVectors(s.name);
          assertEquals(vectors.length, 10);
          for (const v of vectors) {
            // expandDecapsKeyG: the seed of ECDH follows the one of ML-KEM
            const seedT = shake256(
              hexToBytes(v.seed),
              PQ_SEED_SIZE + s.tSeedSize,
            ).subarray(PQ_SEED_SIZE);
            const ekT = v.encapsulation_key.slice(2 * s.pqPkSize);
            const ctT = v.ciphertext.slice(2 * s.pqCtSize);

            const [pk, sk] = await s.deriveT(seedT, opts);
            assertEquals(bytesToHex(pk), ekT);
            assertEquals(bytesToHex(sk), v.decapsulation_key_t);

            const sender = await s.createTEncapsulator(pk, opts);
            const [ct, ss] = await sender.encap({
              seed: hexToBytes(v.randomness).subarray(PQ_ENCAP_SEED_SIZE),
            });
            assertEquals(bytesToHex(ct), ctT);
            assertEquals(ss.length, size);

            const recipient = await s.createTDecapsulator(seedT, opts);
            assertEquals(bytesToHex(recipient.publicKey), ekT);
            assertEquals(await recipient.decap(ct), ss);
            recipient.destroy();
          }
        });

        it("should do ECDH as another implementation does", async () => {
          for (let i = 0; i < 5; i++) {
            const seed = random(s.tSeedSize);
            const [pk, sk] = await s.deriveT(seed, opts);
            // The first scalar is taken, but once in 2^32 for P-256.
            assertEquals(sk, seed.subarray(0, size));
            const recipient = ecdh(sk);
            assertEquals(pk, recipient.publicKey);

            const k = random(s.tSeedSize);
            const ephemeral = ecdh(k.subarray(0, size));
            const sender = await s.createTEncapsulator(pk, opts);
            const [ct, ss] = await sender.encap({ seed: k });
            assertEquals(ct, ephemeral.publicKey);
            // the x-coordinate
            assertEquals(ss, ephemeral.sharedSecret(pk));
            assertEquals(ss, recipient.sharedSecret(ct));

            const decapsulator = await s.createTDecapsulator(seed, opts);
            assertEquals(decapsulator.publicKey, pk);
            assertEquals(await decapsulator.decap(ct), ss);
            decapsulator.destroy();
          }
        });

        it("should encapsulate what the decapsulator gets", async () => {
          const seed = random(s.tSeedSize);
          const [pk, sk] = await s.deriveT(seed, opts);
          const sender = await s.createTEncapsulator(pk, opts);
          const recipient = await s.createTDecapsulator(seed, opts);
          const [ct1, ss1] = await sender.encap();
          const [ct2, ss2] = await sender.encap();
          assertEquals(ct1.length, s.tPkSize);
          assertEquals(ct1[0], 4);
          assertEquals(ss1.length, size);
          assertNotEquals(ct1, ct2);
          assertNotEquals(ss1, ss2);
          assertEquals(await recipient.decap(ct1), ss1);
          assertEquals(await recipient.decap(ct2), ss2);
          assertEquals(ecdh(sk).sharedSecret(ct1), ss1);
          recipient.destroy();
        });

        it("should take the scalars of the base point and of twice it", async () => {
          const [pk1, sk1] = await s.deriveT(seedOf(1n), opts);
          assertEquals(bytesToHex(pk1), curve.g);
          assertEquals(sk1, scalarOf(1n, size));
          const [pk2, sk2] = await s.deriveT(seedOf(2n), opts);
          assertEquals(bytesToHex(pk2), curve.g2);
          assertEquals(sk2, scalarOf(2n, size));
          // the greatest scalar: the base point with the other y-coordinate
          const [pk3, sk3] = await s.deriveT(seedOf(order - 1n), opts);
          assertEquals(
            bytesToHex(pk3).slice(0, 2 + 2 * size),
            curve.g.slice(0, 2 + 2 * size),
          );
          assertNotEquals(bytesToHex(pk3), curve.g);
          assertEquals(sk3, scalarOf(order - 1n, size));
        });

        it("should skip what is not a scalar in the seed", async () => {
          const invalid = [
            scalarOf(0n, size),
            scalarOf(order, size),
            scalarOf(order + 1n, size),
            new Uint8Array(size).fill(0xff),
          ];
          // P-256 has four scalars to try, and P-384 one.
          const tries = s.tSeedSize / size;
          assertEquals(tries, curve.name === "P-256" ? 4 : 1);
          for (let valid = 0; valid < tries; valid++) {
            for (const first of invalid) {
              // what is not a scalar, then the scalar 2, then anything
              const seed = concat(
                ...Array.from(
                  { length: tries },
                  (_, i) =>
                    i < valid
                      ? (i === 0 ? first : invalid[i])
                      : i === valid
                      ? scalarOf(2n, size)
                      : random(size),
                ),
              );
              const [pk, sk] = await s.deriveT(seed, opts);
              assertEquals(bytesToHex(pk), curve.g2);
              assertEquals(sk, scalarOf(2n, size));
              const recipient = await s.createTDecapsulator(seed, opts);
              assertEquals(bytesToHex(recipient.publicKey), curve.g2);
              recipient.destroy();
              const sender = await s.createTEncapsulator(
                hexToBytes(curve.g),
                opts,
              );
              const [ct, ss] = await sender.encap({ seed });
              assertEquals(bytesToHex(ct), curve.g2);
              // 2G is the shared point, of which the x-coordinate is taken
              assertEquals(
                bytesToHex(ss),
                curve.g2.slice(2, 2 + 2 * size),
              );
            }
          }
        });

        it("should reject a seed which has no scalar", async () => {
          const invalid = [
            scalarOf(0n, size),
            scalarOf(order, size),
            scalarOf(order + 1n, size),
            new Uint8Array(size).fill(0xff),
          ];
          const tries = s.tSeedSize / size;
          const sender = await s.createTEncapsulator(hexToBytes(curve.g), opts);
          for (let shift = 0; shift < invalid.length; shift++) {
            const seed = concat(
              ...Array.from(
                { length: tries },
                (_, i) => invalid[(i + shift) % invalid.length],
              ),
            );
            const message = "Rejection sampling failed";
            await assertRejects(
              () => s.deriveT(seed, opts),
              HybridKemError,
              message,
            );
            await assertRejects(
              () => s.createTDecapsulator(seed, opts),
              HybridKemError,
              message,
            );
            await assertRejects(
              () => sender.encap({ seed }),
              HybridKemError,
              message,
            );
          }
        });

        it("should reject a point which is not in the uncompressed form", async () => {
          const seed = random(s.tSeedSize);
          const [pk] = await s.deriveT(seed, opts);
          const recipient = await s.createTDecapsulator(seed, opts);
          const x = pk.subarray(1, 1 + size);
          // the compressed form, which the runtimes take
          const compressed = concat(
            Uint8Array.of(2 + (pk[pk.length - 1] & 1)),
            x,
          );
          // the hybrid form, and what is of no form
          const hybrid = pk.slice();
          hybrid[0] = 6 + (pk[pk.length - 1] & 1);
          const none = pk.slice();
          none[0] = 0;
          const padded = concat(compressed, new Uint8Array(size));
          for (
            const [bad, message] of [
              [compressed, `must be ${s.tPkSize} octets in length`],
              [pk.subarray(1), `must be ${s.tPkSize} octets in length`],
              [
                concat(pk, Uint8Array.of(0)),
                `must be ${s.tPkSize} octets in length`,
              ],
              [new Uint8Array(0), `must be ${s.tPkSize} octets in length`],
              [hybrid, "must be in the uncompressed form"],
              [none, "must be in the uncompressed form"],
              [padded, "must be in the uncompressed form"],
              [new Uint8Array(s.tPkSize), "must be in the uncompressed form"],
              [pk.buffer, "must be a Uint8Array"],
              [Array.from(pk), "must be a Uint8Array"],
              [undefined, "must be a Uint8Array"],
            ] as [Uint8Array, string][]
          ) {
            await assertRejects(
              () => s.createTEncapsulator(bad, opts),
              HybridKemError,
              message,
            );
            await assertRejects(
              () => recipient.decap(bad),
              HybridKemError,
              message,
            );
          }
          recipient.destroy();
        });

        it("should reject a point which is not on the curve", async () => {
          const seed = random(s.tSeedSize);
          const [pk] = await s.deriveT(seed, opts);
          const recipient = await s.createTDecapsulator(seed, opts);
          const off = pk.slice();
          off[off.length - 1] ^= 1;
          // the point at infinity is none either, however it is written
          const zero = new Uint8Array(s.tPkSize);
          zero[0] = 4;
          // coordinates which are not less than the prime
          const big = new Uint8Array(s.tPkSize).fill(0xff);
          big[0] = 4;
          for (const bad of [off, zero, big]) {
            await assertRejects(() => recipient.decap(bad), HybridKemError);
            // Some runtimes tell when they import the key, and the others
            // when they use it.
            await assertRejects(
              async () => {
                const sender = await s.createTEncapsulator(bad, opts);
                await sender.encap();
              },
              HybridKemError,
            );
            await assertRejects(
              async () => {
                const sender = await s.createTEncapsulator(bad, opts);
                await sender.encap({ seed });
              },
              HybridKemError,
            );
          }
          // and it still decapsulates
          const [ct, ss] = await (await s.createTEncapsulator(pk, opts))
            .encap();
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
        });

        it("should use the arguments as they are when called", async () => {
          const seed = random(s.tSeedSize);
          const [pk, sk] = await s.deriveT(seed, opts);

          const pkBuf = pk.slice();
          const creatingSender = s.createTEncapsulator(pkBuf, opts);
          pkBuf.fill(0);
          const sender = await creatingSender;

          const k = random(s.tSeedSize);
          const kBuf = k.slice();
          const encapsulating = sender.encap({ seed: kBuf });
          kBuf.fill(0);
          const [ct, ss] = await encapsulating;
          assertEquals(ct, ecdh(k.subarray(0, size)).publicKey);
          assertEquals(ss, ecdh(sk).sharedSecret(ct));

          const seedBuf = seed.slice();
          const creatingRecipient = s.createTDecapsulator(seedBuf, opts);
          seedBuf.fill(0);
          const recipient = await creatingRecipient;
          assertEquals(recipient.publicKey, pk);

          const ctBuf = ct.slice();
          const decapsulating = recipient.decap(ctBuf);
          ctBuf.fill(0);
          assertEquals(await decapsulating, ss);
          recipient.destroy();
        });

        it("should make decap reject after destroy", async () => {
          const seed = random(s.tSeedSize);
          const recipient = await s.createTDecapsulator(seed, opts);
          const pk = recipient.publicKey.slice();
          recipient.destroy();
          recipient.destroy();
          await assertRejects(
            () => recipient.decap(pk),
            HybridKemError,
            "the decapsulator has been destroyed",
          );
          assertEquals(recipient.publicKey, pk);
        });

        it("should reject a seed of another size", async () => {
          const sender = await s.createTEncapsulator(hexToBytes(curve.g), opts);
          for (
            const [bad, message] of [
              // a scalar, which is the whole seed for P-384 only
              [random(32), `must be ${s.tSeedSize} octets in length`],
              [
                random(s.tSeedSize - 1),
                `must be ${s.tSeedSize} octets in length`,
              ],
              [
                random(s.tSeedSize + 1),
                `must be ${s.tSeedSize} octets in length`,
              ],
              [new Uint8Array(0), `must be ${s.tSeedSize} octets in length`],
              [random(s.tSeedSize).buffer, "must be a Uint8Array"],
              [null, "must be a Uint8Array"],
            ] as [Uint8Array, string][]
          ) {
            await assertRejects(
              () => s.deriveT(bad, opts),
              HybridKemError,
              `seed ${message}`,
            );
            await assertRejects(
              () => s.createTDecapsulator(bad, opts),
              HybridKemError,
              `seed ${message}`,
            );
            await assertRejects(
              () => sender.encap({ seed: bad }),
              HybridKemError,
              `seed ${message}`,
            );
          }
        });
      });
    }

    describe("useWebCrypto", () => {
      it("should reject an invalid option", async () => {
        for (const useWebCrypto of ["yes", "false", 1, 0, {}]) {
          const invalid = { useWebCrypto } as X25519CreateOptions;
          const message = 'useWebCrypto must be a boolean or "auto"';
          await assertRejects(
            () => s.deriveT(random(s.tSeedSize), invalid),
            HybridKemError,
            message,
          );
          await assertRejects(
            () => s.createTEncapsulator(hexToBytes(curve.g), invalid),
            HybridKemError,
            message,
          );
          await assertRejects(
            () => s.createTDecapsulator(random(s.tSeedSize), invalid),
            HybridKemError,
            message,
          );
        }
      });

      it("should reject if useWebCrypto is false", async () => {
        // There is no ECDH in TypeScript, and x25519 is none.
        const importKey = stub("importKey", isEcdh);
        const generateKey = stub("generateKey", isEcdh);
        for (const opts of [{ useWebCrypto: false }, SUITES[0].js]) {
          await assertRejects(
            () => s.deriveT(random(s.tSeedSize), opts),
            HybridKemError,
            NO_ECDH,
          );
          await assertRejects(
            () => s.createTEncapsulator(hexToBytes(curve.g), opts),
            HybridKemError,
            NO_ECDH,
          );
          await assertRejects(
            () => s.createTDecapsulator(random(s.tSeedSize), opts),
            HybridKemError,
            NO_ECDH,
          );
        }
        assertEquals(importKey.calls, 0);
        assertEquals(generateKey.calls, 0);
      });

      it("should not export the private key of an encapsulation", async () => {
        const sender = await s.createTEncapsulator(hexToBytes(curve.g));
        const importKey = stub("importKey", isEcdh);
        const generateKey = stub("generateKey", isEcdh);
        const deriveBits = stub("deriveBits", isEcdh);
        const exportKey = stub("exportKey", isEcdh);
        const [ct, ss] = await sender.encap();
        assertEquals(ct.length, s.tPkSize);
        assertEquals(ss.length, size);
        // a key pair which is not extractable, whose public key is exported
        assertEquals(generateKey.calls, 1);
        assertEquals(deriveBits.calls, 1);
        assertEquals(exportKey.calls, 1);
        assertEquals(importKey.calls, 0);
      });

      it("should take the public key out of the JWK of the private key", async () => {
        const isEcdsa = (name: string) => name === "ECDSA";
        const importKey = stub("importKey", isEcdsa);
        const sign = stub("sign", isEcdsa);
        const verify = stub("verify", isEcdsa);
        const exportKey = stub("exportKey", isEcdh);
        const [pk] = await s.deriveT(seedOf(1n));
        assertEquals(bytesToHex(pk), curve.g);
        // the JWK of the private key, and the public key
        assertEquals(exportKey.calls, 2);
        assertEquals(importKey.calls + sign.calls + verify.calls, 0);
      });

      it("should derive the public key where the private key has no JWK", async () => {
        // as Firefox, for a private key which came without its public key
        const isEcdsa = (name: string) => name === "ECDSA";
        const noJwk = stub("exportKey", isEcdh, (args) => {
          if (args[0] === "jwk" && (args[1] as CryptoKey).type === "private") {
            return Promise.reject(new DOMException("no", "OperationError"));
          }
          return original("exportKey")!.apply(crypto.subtle, args);
        });
        const extractable: unknown[] = [];
        stub("importKey", (name) => isEcdh(name) || isEcdsa(name), (args) => {
          if (args[0] === "pkcs8") {
            extractable.push([(args[2] as { name: string }).name, args[3]]);
          }
          return original("importKey")!.apply(crypto.subtle, args);
        });
        const sign = stub("sign", isEcdsa);
        const verify = stub("verify", isEcdsa);

        // the base point, twice it, and the base point with the other
        // y-coordinate: both of the points of an x-coordinate
        const [pk1] = await s.deriveT(seedOf(1n));
        assertEquals(bytesToHex(pk1), curve.g);
        // the JWK is asked for first, and the scalar is then not extractable
        assertEquals(extractable, [
          ["ECDH", true],
          ["ECDH", false],
          ["ECDSA", false],
        ]);
        assertEquals(sign.calls, 1);
        const [pk2] = await s.deriveT(seedOf(2n));
        assertEquals(bytesToHex(pk2), curve.g2);
        const [pk3] = await s.deriveT(seedOf(order - 1n));
        assertEquals(
          bytesToHex(pk3).slice(0, 2 + 2 * size),
          curve.g.slice(0, 2 + 2 * size),
        );
        assertNotEquals(bytesToHex(pk3), curve.g);
        assertEquals(pk3.length, s.tPkSize);
        assertEquals(sign.calls, 3);
        // the point whose y-coordinate is even is tried first
        const tries = [pk1, pk2, pk3].map((pk) => 1 + (pk[pk.length - 1] & 1));
        assertEquals(tries.includes(1) && tries.includes(2), true);
        assertEquals(verify.calls, tries[0] + tries[1] + tries[2]);

        // and the test vectors
        for (const v of await loadVectors(s.name)) {
          const seedT = shake256(
            hexToBytes(v.seed),
            PQ_SEED_SIZE + s.tSeedSize,
          ).subarray(PQ_SEED_SIZE);
          const ekT = v.encapsulation_key.slice(2 * s.pqPkSize);
          const ctT = v.ciphertext.slice(2 * s.pqCtSize);
          const [pk] = await s.deriveT(seedT);
          assertEquals(bytesToHex(pk), ekT);
          const sender = await s.createTEncapsulator(pk);
          const [ct, ss] = await sender.encap({
            seed: hexToBytes(v.randomness).subarray(PQ_ENCAP_SEED_SIZE),
          });
          assertEquals(bytesToHex(ct), ctT);
          const recipient = await s.createTDecapsulator(seedT);
          assertEquals(bytesToHex(recipient.publicKey), ekT);
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
        }
        assertNotEquals(noJwk.calls, 0);
      });

      it("should hold a private key which is not extractable", async () => {
        const extractable: unknown[] = [];
        stub("importKey", isEcdh, function (args) {
          extractable.push([args[0], args[3]]);
          return notImported();
        });
        await assertRejects(
          () => s.createTDecapsulator(random(s.tSeedSize)),
          HybridKemError,
        );
        // the one which decapsulates comes first
        assertEquals(extractable, [["pkcs8", false]]);
      });
    });
  });
});

function notImported(): Promise<never> {
  return Promise.reject(new DOMException("stop", "OperationError"));
}
