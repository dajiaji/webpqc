import {
  assertEquals,
  assertNotEquals,
  assertRejects,
  assertStrictEquals,
  assertThrows,
} from "@std/assert";
import type {
  MlKemDecapsulatorOptions,
  MlKemEncapsulatorOptions,
  MlKemKeyGenOptions,
} from "@webpqc/mlkem";
import { afterEach, describe, it } from "@std/testing/bdd";

import {
  type CreateKemDecapsulator,
  type CreateKemEncapsulator,
  type CreateTraditionalDecapsulator,
  type CreateTraditionalEncapsulator,
  type DeriveKemKeyPair,
  type DeriveTraditionalKeyPair,
  hybridKemDecap,
  hybridKemEncap,
  HybridKemError,
  hybridKemKeyGen,
  type KemEncapOptions,
  x25519,
  type X25519Options,
} from "../mod.ts";
import { restore } from "./subtle.ts";
import {
  bytesToHex,
  decapsulatorOptionsOf,
  encapsulatorOptionsOf,
  functionsOf,
  hexToBytes,
  keyGenOptionsOf,
  type Mode,
  PQ_ENCAP_SEED_SIZE,
  PQ_SEED_SIZE,
  pqOptionsOf,
  referenceDecap,
  sha3_256,
  shake256,
  type Suite,
  SUITES,
  tOptionsOf,
} from "./utils.ts";
import { loadVectors } from "./vectors.ts";

const random = (size: number) => crypto.getRandomValues(new Uint8Array(size));

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

const P = 2n ** 255n - 19n;

/** The u-coordinate of an integer, which may be 2^255 or more. */
function le(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

// The u-coordinates of the points of X25519 whose order is 1, 2, 4 or 8.
const LOW_ORDER = [
  0n,
  1n,
  325606250916557431795983626356110631294008115727848805560023387167927233504n,
  39382357235489614581723060781553021112529911719440698176882885853963445705823n,
  P - 1n,
  P,
  P + 1n,
].flatMap((n) => [le(n), le(n | (1n << 255n))]);

/** A call of a function of a component: its first argument and its options. */
interface Call {
  key: Uint8Array;
  opts: unknown;
}

/**
 * The functions of the components of a hybrid KEM, which tell their calls.
 * One which is given no options is the component with its fallback, so that
 * it works on every runtime.
 */
function spyOn(s: Suite) {
  const calls = {
    derivePq: [] as Call[],
    deriveT: [] as Call[],
    createPqEncapsulator: [] as Call[],
    createTEncapsulator: [] as Call[],
    createPqDecapsulator: [] as Call[],
    createTDecapsulator: [] as Call[],
    encapPq: [] as (Uint8Array | undefined)[],
    encapT: [] as (Uint8Array | undefined)[],
    destroyPq: 0,
    destroyT: 0,
  };
  const derivePq: DeriveKemKeyPair<MlKemKeyGenOptions> = (seed, opts) => {
    calls.derivePq.push({ key: seed.slice(), opts });
    return s.pq.derive(seed, opts ?? pqOptionsOf(s.pq.keyGen));
  };
  const deriveT: DeriveTraditionalKeyPair<X25519Options> = Object.assign(
    (seed: Uint8Array, opts?: X25519Options) => {
      calls.deriveT.push({ key: seed.slice(), opts });
      return s.deriveT(seed, opts ?? tOptionsOf(s));
    },
    { hybrid: s.deriveT.hybrid },
  );
  const createPqEncapsulator: CreateKemEncapsulator<
    MlKemEncapsulatorOptions
  > = async (pk, opts) => {
    calls.createPqEncapsulator.push({ key: pk.slice(), opts });
    const e = await s.pq.createEncapsulator(
      pk,
      opts ?? pqOptionsOf(s.pq.encap),
    );
    return {
      encap: (o?: KemEncapOptions) => {
        calls.encapPq.push(o?.seed?.slice());
        return e.encap(o);
      },
    };
  };
  const createTEncapsulator: CreateTraditionalEncapsulator<X25519Options> =
    Object.assign(
      async (pk: Uint8Array, opts?: X25519Options) => {
        calls.createTEncapsulator.push({ key: pk.slice(), opts });
        const e = await s.createTEncapsulator(pk, opts ?? tOptionsOf(s));
        return {
          encap: (o?: KemEncapOptions) => {
            calls.encapT.push(o?.seed?.slice());
            return e.encap(o);
          },
        };
      },
      { hybrid: s.createTEncapsulator.hybrid },
    );
  const createPqDecapsulator: CreateKemDecapsulator<
    MlKemDecapsulatorOptions
  > = async (sk, opts) => {
    calls.createPqDecapsulator.push({ key: sk.slice(), opts });
    const d = await s.pq.createDecapsulator(
      sk,
      opts ?? pqOptionsOf(s.pq.decap),
    );
    return {
      decap: (ct: Uint8Array) => d.decap(ct),
      destroy: () => {
        calls.destroyPq++;
        d.destroy();
      },
    };
  };
  const createTDecapsulator: CreateTraditionalDecapsulator<X25519Options> =
    Object.assign(
      async (seed: Uint8Array, opts?: X25519Options) => {
        calls.createTDecapsulator.push({ key: seed.slice(), opts });
        const d = await s.createTDecapsulator(seed, opts ?? tOptionsOf(s));
        return {
          publicKey: d.publicKey,
          decap: (ct: Uint8Array) => d.decap(ct),
          destroy: () => {
            calls.destroyT++;
            d.destroy();
          },
        };
      },
      { hybrid: s.createTDecapsulator.hybrid },
    );
  return {
    calls,
    derivePq,
    deriveT,
    createPqEncapsulator,
    createTEncapsulator,
    createPqDecapsulator,
    createTDecapsulator,
  };
}

SUITES.forEach((s) => {
  const pkSize = s.pqPkSize + s.tPkSize;
  const ctSize = s.pqCtSize + s.tPkSize;
  const encapSeedSize = PQ_ENCAP_SEED_SIZE + s.tSeedSize;
  const label = hexToBytes(s.label);
  const modes = Object.entries(s.modes);

  const { derive, generate, createEncapsulator, createDecapsulator } =
    functionsOf(s);

  const sharedSecret = (sk: Uint8Array, ct: Uint8Array, mode?: Mode) =>
    referenceDecap(s, sk, ct, mode);

  /** ML-KEM of the private key, as the hybrid KEM has it. */
  const pqDecapsulatorOf = (sk: Uint8Array) =>
    s.pq.createDecapsulator(
      shake256(sk, PQ_SEED_SIZE),
      pqOptionsOf(s.pq.decap),
    );

  describe(s.name, () => {
    afterEach(restore);

    for (const [what, mode] of modes) {
      describe(what, () => {
        it("should match the test vectors", async () => {
          const vectors = await loadVectors(s.name);
          assertEquals(vectors.length, 10);
          for (const v of vectors) {
            const seed = hexToBytes(v.seed);
            // The private key is the seed, which ML-KEM gets the first part of.
            assertEquals(v.decapsulation_key, v.seed);
            assertEquals(
              bytesToHex(shake256(seed, PQ_SEED_SIZE)),
              v.decapsulation_key_pq,
            );

            const [pk, sk] = await derive(seed, mode);
            assertEquals(bytesToHex(pk), v.encapsulation_key);
            assertEquals(bytesToHex(sk), v.decapsulation_key);

            const sender = await createEncapsulator(pk, mode);
            const [ct, ss] = await sender.encap({
              seed: hexToBytes(v.randomness),
            });
            assertEquals(bytesToHex(ct), v.ciphertext);
            assertEquals(bytesToHex(ss), v.shared_secret);

            const recipient = await createDecapsulator(sk, mode);
            assertEquals(
              bytesToHex(await recipient.decap(hexToBytes(v.ciphertext))),
              v.shared_secret,
            );
            // what is encapsulated without the seed, too
            const [ct2, ss2] = await sender.encap();
            assertNotEquals(ct2, ct);
            assertEquals(await recipient.decap(ct2), ss2);
            recipient.destroy();
          }
        });

        it("should generate a key pair, encapsulate and decapsulate", async () => {
          const [pk, sk] = await generate(mode);
          assertEquals(pk.length, pkSize);
          assertEquals(sk.length, 32);
          assertEquals(await derive(sk, mode), [pk, sk]);
          const [pk2, sk2] = await generate(mode);
          assertNotEquals(sk2, sk);
          assertNotEquals(pk2, pk);

          const sender = await createEncapsulator(pk, mode);
          const recipient = await createDecapsulator(sk, mode);
          assertEquals(sender.alg, s.name);
          assertEquals(recipient.alg, s.name);
          const [ct, ss] = await sender.encap();
          assertEquals(ct.length, ctSize);
          assertEquals(ss.length, 32);
          assertEquals(await recipient.decap(ct), ss);
          assertEquals(await sharedSecret(sk, ct, mode), ss);
          // again, and at once
          const [ct2, ss2] = await sender.encap();
          assertNotEquals(ct2, ct);
          assertNotEquals(ss2, ss);
          assertEquals(
            await Promise.all([recipient.decap(ct), recipient.decap(ct2)]),
            [ss, ss2],
          );
          recipient.destroy();

          // and a key of another key pair gets another shared secret
          const other = await createDecapsulator(sk2, mode);
          assertNotEquals(await other.decap(ct), ss);
          other.destroy();
        });

        it("should interoperate with the other modes", async () => {
          const [pk, sk] = await generate(mode);
          const sender = await createEncapsulator(pk, mode);
          const recipient = await createDecapsulator(sk, mode);
          const seed = random(encapSeedSize);
          const expected = await sender.encap({ seed });
          for (const [other, o] of modes) {
            assertEquals(await derive(sk, o), [pk, sk], other);
            const theirs = await createEncapsulator(pk, o);
            assertEquals(await theirs.encap({ seed }), expected, other);
            const [ct, ss] = await theirs.encap();
            assertEquals(await recipient.decap(ct), ss, other);
            const they = await createDecapsulator(sk, o);
            assertEquals(await they.decap(expected[0]), expected[1], other);
            they.destroy();
          }
          recipient.destroy();
        });

        it("should reject the post-quantum part of a ciphertext implicitly", async () => {
          const [pk, sk] = await generate(mode);
          const [ct, ss] = await (await createEncapsulator(pk, mode)).encap();
          const recipient = await createDecapsulator(sk, mode);
          for (const i of [0, s.pqCtSize - 1]) {
            const modified = ct.slice();
            modified[i] ^= 1;
            const rejected = await recipient.decap(modified);
            assertNotEquals(rejected, ss);
            assertEquals(rejected, await sharedSecret(sk, modified, mode));
          }
          // and it still decapsulates the ciphertext
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
        });

        if (s.js !== undefined) {
          const js = s.js;
          // X25519 of RFC 7748 gives zero for them, which the combiner
          // takes: neither draft has them rejected. The Web Cryptography
          // API rejects them, for X25519 and for the hybrid KEM.
          it("should take an X25519 part of low order as RFC 7748 does", async () => {
            const [pk, sk] = await generate(mode);
            const sender = await createEncapsulator(pk, mode);
            const recipient = await createDecapsulator(sk, mode);
            const [ct, ss] = await sender.encap();
            const zero = new Uint8Array(32);
            for (const u of LOW_ORDER) {
              const hex = bytesToHex(u);
              // as the X25519 part of a ciphertext
              const modified = ct.slice();
              modified.set(u, s.pqCtSize);
              const expected = sha3_256(
                await (await pqDecapsulatorOf(sk)).decap(
                  ct.subarray(0, s.pqCtSize),
                ),
                zero,
                u,
                pk.subarray(s.pqPkSize),
                label,
              );
              assertEquals(await recipient.decap(modified), expected, hex);
              assertEquals(await sharedSecret(sk, modified, js), expected, hex);
              // and it still decapsulates the others
              assertEquals(await recipient.decap(ct), ss, hex);

              // as the X25519 part of a public key
              const weak = pk.slice();
              weak.set(u, s.pqPkSize);
              const k = random(encapSeedSize);
              const theirs = await createEncapsulator(weak, mode);
              const [ct1, ss1] = await theirs.encap({ seed: k });
              assertEquals(
                [ct1, ss1],
                await (await createEncapsulator(weak, js)).encap({ seed: k }),
                hex,
              );
              const [ct2, ss2] = await theirs.encap();
              assertEquals(ct2.length, ctSize, hex);
              assertEquals(
                ss2,
                sha3_256(
                  await (await pqDecapsulatorOf(sk)).decap(
                    ct2.subarray(0, s.pqCtSize),
                  ),
                  zero,
                  ct2.subarray(s.pqCtSize),
                  u,
                  label,
                ),
                hex,
              );
            }
            recipient.destroy();
          });
        }

        it("should use the arguments as they are when called", async () => {
          const seed = random(32);
          const seedBuf = seed.slice();
          const deriving = derive(seedBuf, mode);
          seedBuf.fill(0);
          const [pk, sk] = await deriving;
          assertEquals(sk, seed);
          // The private key is a copy of the seed.
          sk.fill(0);
          assertEquals(seedBuf, sk);
          assertNotEquals(seed, sk);

          const pkBuf = pk.slice();
          const creatingSender = createEncapsulator(pkBuf, mode);
          pkBuf.fill(0);
          const sender = await creatingSender;

          const k = random(encapSeedSize);
          const kBuf = k.slice();
          const encapsulating = sender.encap({ seed: kBuf });
          kBuf.fill(0);
          const [ct, ss] = await encapsulating;
          assertEquals(await sharedSecret(seed, ct, mode), ss);
          assertEquals(
            [ct, ss],
            await (await createEncapsulator(pk, mode)).encap({ seed: k }),
          );

          const skBuf = seed.slice();
          const creatingRecipient = createDecapsulator(skBuf, mode);
          skBuf.fill(0);
          const recipient = await creatingRecipient;

          const ctBuf = ct.slice();
          const decapsulating = recipient.decap(ctBuf);
          ctBuf.fill(0);
          assertEquals(await decapsulating, ss);
          recipient.destroy();
        });

        it("should make decap reject after destroy", async () => {
          const [pk, sk] = await generate(mode);
          const [ct, ss] = await (await createEncapsulator(pk, mode)).encap();
          const message = "the decapsulator has been destroyed";

          // one which has decapsulated, and one which has not
          const used = await createDecapsulator(sk, mode);
          assertEquals(await used.decap(ct), ss);
          const unused = await createDecapsulator(sk, mode);
          for (const recipient of [used, unused]) {
            recipient.destroy();
            recipient.destroy();
            await assertRejects(
              () => recipient.decap(ct),
              HybridKemError,
              message,
            );
            assertEquals(recipient.alg, s.name);
          }

          // while it decapsulates
          const recipient = await createDecapsulator(sk, mode);
          const decapsulating = recipient.decap(ct);
          recipient.destroy();
          await assertRejects(() => decapsulating, HybridKemError, message);
        });

        it("should reject what is not a key or a ciphertext", async () => {
          const [pk, sk] = await generate(mode);
          const sender = await createEncapsulator(pk, mode);
          const recipient = await createDecapsulator(sk, mode);
          const [ct] = await sender.encap();
          const cases: [string, number, (v: Uint8Array) => Promise<unknown>][] =
            [
              ["seed", 32, (v) => derive(v, mode)],
              ["pk", pkSize, (v) => createEncapsulator(v, mode)],
              ["sk", 32, (v) => createDecapsulator(v, mode)],
              ["seed", encapSeedSize, (v) => sender.encap({ seed: v })],
              ["ct", ctSize, (v) => recipient.decap(v)],
            ];
          for (const [name, size, fn] of cases) {
            const ok = random(size);
            for (
              const bad of [
                ok.subarray(1),
                concat(ok, Uint8Array.of(0)),
                new Uint8Array(0),
                // the size of a part
                ok.subarray(0, s.pqPkSize),
                ok.subarray(0, s.pqCtSize),
                ok.subarray(0, PQ_ENCAP_SEED_SIZE),
              ]
            ) {
              if (bad.length === size) continue;
              await assertRejects(
                () => fn(bad),
                HybridKemError,
                `${name} must be ${size} octets in length`,
              );
            }
            // The length is checked before the copy: what is detached has no
            // octets, and is not copied, which would throw another error.
            const detached = ok.slice();
            structuredClone(detached.buffer, {
              transfer: [detached.buffer as ArrayBuffer],
            });
            await assertRejects(
              () => fn(detached),
              HybridKemError,
              `${name} must be ${size} octets in length`,
            );
            for (
              const bad of [
                ok.buffer,
                Array.from(ok),
                bytesToHex(ok),
                new Uint16Array(size / 2),
                new DataView(ok.buffer),
                { length: size },
                null,
                1,
              ] as unknown as Uint8Array[]
            ) {
              await assertRejects(
                () => fn(bad),
                HybridKemError,
                `${name} must be a Uint8Array`,
              );
            }
          }
          // undefined is no key either, though no seed for encap
          const missing = undefined as unknown as Uint8Array;
          await assertRejects(() => derive(missing, mode), HybridKemError);
          await assertRejects(
            () => createEncapsulator(missing, mode),
            HybridKemError,
          );
          await assertRejects(
            () => createDecapsulator(missing, mode),
            HybridKemError,
          );
          await assertRejects(() => recipient.decap(missing), HybridKemError);
          // and it still decapsulates
          assertEquals((await recipient.decap(ct)).length, 32);
          recipient.destroy();
        });

        it("should reject a public key of ML-KEM which is not valid", async () => {
          const [pk] = await generate(mode);
          // a coefficient which is not reduced (FIPS 203, Section 7.2)
          const bad = pk.slice();
          bad[0] = 0xff;
          bad[1] |= 0x0f;
          await assertRejects(
            () => createEncapsulator(bad, mode),
            HybridKemError,
          );
        });

        it("should not hold the keys where they can be read", async () => {
          const [pk, sk] = await generate(mode);
          const sender = await createEncapsulator(pk, mode);
          const recipient = await createDecapsulator(sk, mode);
          for (const instance of [sender, recipient]) {
            assertEquals(Object.keys(instance), []);
            assertEquals(Object.getOwnPropertyNames(instance), []);
            assertEquals(Object.getOwnPropertySymbols(instance), []);
            assertEquals(JSON.stringify(instance), "{}");
            // The name is not to be changed.
            assertThrows(() => {
              (instance as { alg: string }).alg = "ML-KEM-768";
            }, TypeError);
            assertEquals(instance.alg, s.name);
          }
          recipient.destroy();
        });
      });
    }

    describe("the components", () => {
      // The options of the functions of the components: the objects which
      // the caller gives are given to them as they are.
      const optionsOf = <F>(fallback: F) => ({
        pq: pqOptionsOf(fallback),
        t: s.tFallback ? { fallback: x25519 } : {},
      });
      const forced = { forceFallback: true };

      it("should be given the parts of the keys and their options", async () => {
        const spy = spyOn(s);
        const { calls } = spy;
        const seed = random(32);
        const expanded = shake256(seed, PQ_SEED_SIZE + s.tSeedSize);
        const seedPq = expanded.subarray(0, PQ_SEED_SIZE);
        const seedT = expanded.subarray(PQ_SEED_SIZE);

        // expandDecapsKeyG: the seed of each component, of SHAKE256
        const keyGen = optionsOf(s.pq.keyGen);
        const [pk, sk] = await s.raw.derive(seed, {
          fallback: hybridKemKeyGen(spy.derivePq, spy.deriveT, keyGen),
          ...forced,
        });
        assertEquals(calls.derivePq.length, 1);
        assertEquals(calls.deriveT.length, 1);
        assertEquals(calls.derivePq[0].key, seedPq);
        assertEquals(calls.deriveT[0].key, seedT);
        assertStrictEquals(calls.derivePq[0].opts, keyGen.pq);
        assertStrictEquals(calls.deriveT[0].opts, keyGen.t);
        assertEquals(pk, await derive(seed).then(([k]) => k));

        // the public key of each component
        const encap = optionsOf(s.pq.encap);
        const sender = await s.raw.createEncapsulator(pk, {
          fallback: hybridKemEncap(
            spy.createPqEncapsulator,
            spy.createTEncapsulator,
            encap,
          ),
          ...forced,
        });
        assertEquals(calls.createPqEncapsulator.length, 1);
        assertEquals(calls.createTEncapsulator.length, 1);
        assertEquals(
          calls.createPqEncapsulator[0].key,
          pk.subarray(0, s.pqPkSize),
        );
        assertEquals(
          calls.createTEncapsulator[0].key,
          pk.subarray(s.pqPkSize),
        );
        assertStrictEquals(calls.createPqEncapsulator[0].opts, encap.pq);
        assertStrictEquals(calls.createTEncapsulator[0].opts, encap.t);

        // the seed of each component, and none without one
        const k = random(encapSeedSize);
        const [ct] = await sender.encap({ seed: k });
        await sender.encap();
        assertEquals(calls.encapPq, [
          k.subarray(0, PQ_ENCAP_SEED_SIZE),
          undefined,
        ]);
        assertEquals(calls.encapT, [
          k.subarray(PQ_ENCAP_SEED_SIZE),
          undefined,
        ]);

        // the seed of each component again, once for all the ciphertexts
        const decap = optionsOf(s.pq.decap);
        const recipient = await s.raw.createDecapsulator(sk, {
          fallback: hybridKemDecap(
            spy.createPqDecapsulator,
            spy.createTDecapsulator,
            decap,
          ),
          ...forced,
        });
        await Promise.all([recipient.decap(ct), recipient.decap(ct)]);
        await recipient.decap(ct);
        assertEquals(calls.createPqDecapsulator.length, 1);
        assertEquals(calls.createTDecapsulator.length, 1);
        assertEquals(calls.createPqDecapsulator[0].key, seedPq);
        assertEquals(calls.createTDecapsulator[0].key, seedT);
        assertStrictEquals(calls.createPqDecapsulator[0].opts, decap.pq);
        assertStrictEquals(calls.createTDecapsulator[0].opts, decap.t);

        // and they are destroyed with it
        assertEquals([calls.destroyPq, calls.destroyT], [0, 0]);
        recipient.destroy();
        assertEquals([calls.destroyPq, calls.destroyT], [1, 1]);
      });

      it("should be given no options if there are none", async () => {
        const spy = spyOn(s);
        const fallbacks = [
          // no options, and options which have none for the components
          () => undefined,
          () => ({}),
          // nor what the options inherit
          () => Object.create({ pq: { fallback: 1 }, t: { fallback: 1 } }),
        ];
        for (const [i, opts] of fallbacks.entries()) {
          const [pk, sk] = await s.raw.generate({
            fallback: hybridKemKeyGen(spy.derivePq, spy.deriveT, opts()),
            ...forced,
          });
          const sender = await s.raw.createEncapsulator(pk, {
            fallback: hybridKemEncap(
              spy.createPqEncapsulator,
              spy.createTEncapsulator,
              opts(),
            ),
            ...forced,
          });
          const recipient = await s.raw.createDecapsulator(sk, {
            fallback: hybridKemDecap(
              spy.createPqDecapsulator,
              spy.createTDecapsulator,
              opts(),
            ),
            ...forced,
          });
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
          for (
            const calls of [
              spy.calls.derivePq,
              spy.calls.deriveT,
              spy.calls.createPqEncapsulator,
              spy.calls.createTEncapsulator,
              spy.calls.createPqDecapsulator,
              spy.calls.createTDecapsulator,
            ]
          ) {
            assertEquals(calls.length, i + 1);
            assertStrictEquals(calls[i].opts, undefined);
          }
        }
      });

      it("should read their options once, when the fallback is made", () => {
        const reads = { pq: 0, t: 0 };
        const opts = {
          get pq() {
            reads.pq++;
            return pqOptionsOf(s.pq.encap);
          },
          get t() {
            reads.t++;
            return tOptionsOf(s);
          },
        };
        hybridKemEncap(s.pq.createEncapsulator, s.createTEncapsulator, opts);
        assertEquals(reads, { pq: 1, t: 1 });
      });

      it("should be any KEM whose keys and ciphertexts are of the sizes", async () => {
        // A KEM which is not ML-KEM, and no KEM to use: the public key is a
        // hash of the private key, the ciphertext one of the public key and
        // of the randomness, and the shared secret one of both.
        const derivePq: DeriveKemKeyPair = (seed) =>
          Promise.resolve([shake256(seed, s.pqPkSize), seed.slice()]);
        const createPqEncapsulator: CreateKemEncapsulator = (pk) => {
          const key = pk.slice();
          return Promise.resolve({
            encap: (o?: KemEncapOptions) => {
              const ct = shake256(
                concat(key, o?.seed ?? random(32)),
                s.pqCtSize,
              );
              return Promise.resolve([ct, sha3_256(key, ct)]);
            },
          });
        };
        const createPqDecapsulator: CreateKemDecapsulator = (sk) => {
          const key = shake256(sk, s.pqPkSize);
          return Promise.resolve({
            decap: (ct: Uint8Array) => Promise.resolve(sha3_256(key, ct)),
            destroy: () => {},
          });
        };
        const t = { t: tOptionsOf(s) };

        const seed = random(32);
        const expanded = shake256(seed, PQ_SEED_SIZE + s.tSeedSize);
        const [pk, sk] = await s.raw.derive(seed, {
          fallback: hybridKemKeyGen(derivePq, s.deriveT, t),
          ...forced,
        });
        const pkPq = shake256(expanded.subarray(0, PQ_SEED_SIZE), s.pqPkSize);
        const tDecapsulator = await s.createTDecapsulator(
          expanded.subarray(PQ_SEED_SIZE),
          tOptionsOf(s),
        );
        assertEquals(pk, concat(pkPq, tDecapsulator.publicKey));
        assertEquals(sk, seed);

        const sender = await s.raw.createEncapsulator(pk, {
          fallback: hybridKemEncap(
            createPqEncapsulator,
            s.createTEncapsulator,
            t,
          ),
          ...forced,
        });
        const recipient = await s.raw.createDecapsulator(sk, {
          fallback: hybridKemDecap(
            createPqDecapsulator,
            s.createTDecapsulator,
            t,
          ),
          ...forced,
        });
        assertEquals(sender.alg, s.name);
        for (const k of [undefined, random(encapSeedSize)]) {
          const [ct, ss] = await sender.encap(k && { seed: k });
          assertEquals(ct.length, ctSize);
          const ctPq = ct.subarray(0, s.pqCtSize);
          const ctT = ct.subarray(s.pqCtSize);
          if (k !== undefined) {
            assertEquals(
              ctPq,
              shake256(
                concat(pkPq, k.subarray(0, PQ_ENCAP_SEED_SIZE)),
                s.pqCtSize,
              ),
            );
          }
          // the combiner: SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)
          assertEquals(
            ss,
            sha3_256(
              sha3_256(pkPq, ctPq),
              await tDecapsulator.decap(ctT),
              ctT,
              tDecapsulator.publicKey,
              label,
            ),
          );
          assertEquals(await recipient.decap(ct), ss);
        }
        recipient.destroy();
        tDecapsulator.destroy();
      });

      it("should be those of one hybrid KEM", async () => {
        const message = `the components are not those of ${s.name}`;
        const t = tOptionsOf(s);
        // the other parameter set of ML-KEM
        await assertRejects(
          () =>
            s.raw.derive(random(32), {
              fallback: hybridKemKeyGen(s.otherPq.derive, s.deriveT, {
                pq: pqOptionsOf(s.otherPq.keyGen),
                t,
              }),
              ...forced,
            }),
          HybridKemError,
          message,
        );
        const [pk, sk] = await derive(random(32));
        // which rejects the public key and the ciphertext, of other sizes
        await assertRejects(
          () =>
            s.raw.createEncapsulator(pk, {
              fallback: hybridKemEncap(
                s.otherPq.createEncapsulator,
                s.createTEncapsulator,
                { pq: pqOptionsOf(s.otherPq.encap), t },
              ),
              ...forced,
            }),
          HybridKemError,
        );
        const [ct] = await (await createEncapsulator(pk)).encap();
        const recipient = await s.raw.createDecapsulator(sk, {
          fallback: hybridKemDecap(
            s.otherPq.createDecapsulator,
            s.createTDecapsulator,
            { pq: pqOptionsOf(s.otherPq.decap), t },
          ),
          ...forced,
        });
        await assertRejects(() => recipient.decap(ct), HybridKemError);
        recipient.destroy();

        // a traditional component of another hybrid KEM
        const other = SUITES.find((o) => o.tPkSize !== s.tPkSize) as Suite;
        await assertRejects(
          () =>
            s.raw.derive(random(32), {
              fallback: hybridKemKeyGen(
                s.pq.derive,
                Object.assign(
                  (seed: Uint8Array) =>
                    other.deriveT(
                      seed.subarray(0, other.tSeedSize),
                      tOptionsOf(other),
                    ),
                  { hybrid: s.deriveT.hybrid },
                ),
                { pq: pqOptionsOf(s.pq.keyGen) },
              ),
              ...forced,
            }),
          HybridKemError,
          other.tSeedSize <= s.tSeedSize ? message : undefined,
        );
      });

      it("should give a ciphertext and a public key of the sizes", async () => {
        const message = `the components are not those of ${s.name}`;
        const [pk, sk] = await derive(random(32));
        const short = (v: Uint8Array) => v.subarray(1);
        const spy = spyOn(s);

        // a ciphertext of the post-quantum component
        const pq = await s.raw.createEncapsulator(pk, {
          fallback: hybridKemEncap(
            async (key: Uint8Array) => {
              const e = await spy.createPqEncapsulator(key);
              return {
                encap: async (eo?: KemEncapOptions) => {
                  const [ct, ss] = await e.encap(eo);
                  return [short(ct), ss] as [Uint8Array, Uint8Array];
                },
              };
            },
            spy.createTEncapsulator,
          ),
          ...forced,
        });
        await assertRejects(() => pq.encap(), HybridKemError, message);

        // one of the traditional component
        const t = await s.raw.createEncapsulator(pk, {
          fallback: hybridKemEncap(
            spy.createPqEncapsulator,
            Object.assign(
              async (key: Uint8Array) => {
                const e = await spy.createTEncapsulator(key);
                return {
                  encap: async (eo?: KemEncapOptions) => {
                    const [ct, ss] = await e.encap(eo);
                    return [short(ct), ss] as [Uint8Array, Uint8Array];
                  },
                };
              },
              { hybrid: s.createTEncapsulator.hybrid },
            ),
          ),
          ...forced,
        });
        await assertRejects(() => t.encap(), HybridKemError, message);

        // a public key of the traditional component
        for (
          const publicKey of [
            (v: Uint8Array) => short(v),
            (v: Uint8Array) => Array.from(v) as unknown as Uint8Array,
            () => undefined as unknown as Uint8Array,
          ]
        ) {
          const before = [spy.calls.destroyPq, spy.calls.destroyT];
          await assertRejects(
            () =>
              s.raw.createDecapsulator(sk, {
                fallback: hybridKemDecap(
                  spy.createPqDecapsulator,
                  Object.assign(
                    async (seed: Uint8Array) => {
                      const d = await spy.createTDecapsulator(seed);
                      return {
                        publicKey: publicKey(d.publicKey),
                        decap: (ct: Uint8Array) => d.decap(ct),
                        destroy: () => d.destroy(),
                      };
                    },
                    { hybrid: s.createTDecapsulator.hybrid },
                  ),
                ),
                ...forced,
              }),
            HybridKemError,
            message,
          );
          // What is created is not left behind.
          assertEquals(
            [spy.calls.destroyPq, spy.calls.destroyT],
            [before[0] + 1, before[1] + 1],
          );
        }
      });

      it("should have the function of the traditional one tell the hybrid KEM", () => {
        const message =
          "the function of the traditional component must be one of a hybrid KEM";
        for (
          const bad of [
            // a function of the post-quantum component
            s.pq.derive,
            // what tells nothing, or not a hybrid KEM
            () => Promise.reject(new Error("called")),
            Object.assign(() => Promise.reject(new Error("called")), {
              hybrid: s.name,
            }),
            Object.assign(() => Promise.reject(new Error("called")), {
              hybrid: {},
            }),
            undefined,
            null,
            s.name,
          ]
        ) {
          // when the fallback is made, not when it is first used
          const e = assertThrows(
            () =>
              hybridKemKeyGen(s.pq.derive, bad as unknown as typeof s.deriveT),
            HybridKemError,
            message,
          );
          assertEquals(e.name, "HybridKemError");
          assertThrows(
            () =>
              hybridKemEncap(
                s.pq.createEncapsulator,
                bad as unknown as typeof s.createTEncapsulator,
              ),
            HybridKemError,
            message,
          );
          assertThrows(
            () =>
              hybridKemDecap(
                s.pq.createDecapsulator,
                bad as unknown as typeof s.createTDecapsulator,
              ),
            HybridKemError,
            message,
          );
        }
      });

      it("should be functions", () => {
        const pq =
          "the function of the post-quantum component must be a function";
        const t =
          "the function of the traditional component must be a function";
        const notT = { hybrid: s.deriveT.hybrid };
        for (const bad of [undefined, null, {}, "derive", 1]) {
          assertThrows(
            () => hybridKemKeyGen(bad as never, s.deriveT),
            HybridKemError,
            pq,
          );
          assertThrows(
            () => hybridKemEncap(bad as never, s.createTEncapsulator),
            HybridKemError,
            pq,
          );
          assertThrows(
            () => hybridKemDecap(bad as never, s.createTDecapsulator),
            HybridKemError,
            pq,
          );
        }
        assertThrows(
          () => hybridKemKeyGen(s.pq.derive, notT as never),
          HybridKemError,
          t,
        );
        assertThrows(
          () => hybridKemEncap(s.pq.createEncapsulator, notT as never),
          HybridKemError,
          t,
        );
        assertThrows(
          () => hybridKemDecap(s.pq.createDecapsulator, notT as never),
          HybridKemError,
          t,
        );
      });

      it("should have their errors wrapped", async () => {
        const [pk, sk] = await generate();
        const failing = () => Promise.reject(new TypeError("broken"));
        const throwing = () => {
          throw new RangeError("broken");
        };
        const t = { t: tOptionsOf(s) };
        for (const bad of [failing, throwing]) {
          const keyGen = {
            fallback: hybridKemKeyGen(bad, s.deriveT, t),
            ...forced,
          };
          const e = await assertRejects(
            () => s.raw.derive(random(32), keyGen),
            HybridKemError,
            "broken",
          );
          assertEquals(e.name, "HybridKemError");
          await assertRejects(
            () => s.raw.generate(keyGen),
            HybridKemError,
            "broken",
          );
          await assertRejects(
            () =>
              s.raw.createEncapsulator(pk, {
                fallback: hybridKemEncap(bad, s.createTEncapsulator, t),
                ...forced,
              }),
            HybridKemError,
            "broken",
          );
          await assertRejects(
            () =>
              s.raw.createDecapsulator(sk, {
                fallback: hybridKemDecap(bad, s.createTDecapsulator, t),
                ...forced,
              }),
            HybridKemError,
            "broken",
          );
        }
      });

      it("should not do without the fallback which they are forced to use", async () => {
        const [pk, sk] = await generate();
        const message = "forceFallback needs the option fallback";
        // The option of the hybrid KEM is not theirs: each has its own.
        const cases: [string, { pq?: never; t?: X25519Options }][] = [
          ["pq", { pq: forced as never, t: tOptionsOf(s) }],
        ];
        if (s.tFallback) {
          // The post-quantum one keeps its fallback: it runs first, and is
          // not to fail where the runtime does not have it.
          cases.push(["t", { t: forced }]);
        }
        for (const [what, components] of cases) {
          const opts = <F>(fallback: F) => ({
            pq: pqOptionsOf(fallback),
            ...components,
          });
          await assertRejects(
            () =>
              s.raw.derive(random(32), {
                fallback: hybridKemKeyGen(
                  s.pq.derive,
                  s.deriveT,
                  opts(s.pq.keyGen),
                ),
                ...forced,
              }),
            HybridKemError,
            message,
            what,
          );
          await assertRejects(
            () =>
              s.raw.createEncapsulator(pk, {
                fallback: hybridKemEncap(
                  s.pq.createEncapsulator,
                  s.createTEncapsulator,
                  opts(s.pq.encap),
                ),
                ...forced,
              }),
            HybridKemError,
            message,
            what,
          );
          await assertRejects(
            () =>
              s.raw.createDecapsulator(sk, {
                fallback: hybridKemDecap(
                  s.pq.createDecapsulator,
                  s.createTDecapsulator,
                  opts(s.pq.decap),
                ),
                ...forced,
              }),
            HybridKemError,
            message,
            what,
          );
        }
      });
    });

    describe("fallback and forceFallback", () => {
      /** The options of a function, whichever it is. */
      type Opts = { fallback?: unknown; forceFallback?: unknown };

      /** The four functions, each with the options which `of` gives it. */
      const calls = (
        pk: Uint8Array,
        sk: Uint8Array,
        of: (opts: Opts | undefined) => never,
      ): [string, () => Promise<unknown>][] => [
        ["generate", () => s.raw.generate(of(keyGenOptionsOf(s)))],
        ["derive", () => s.raw.derive(sk, of(keyGenOptionsOf(s)))],
        [
          "createEncapsulator",
          () => s.raw.createEncapsulator(pk, of(encapsulatorOptionsOf(s))),
        ],
        [
          "createDecapsulator",
          () => s.raw.createDecapsulator(sk, of(decapsulatorOptionsOf(s))),
        ],
      ];

      it("should reject an invalid forceFallback", async () => {
        const [pk, sk] = await generate();
        for (const forceFallback of ["yes", "false", 1, 0, {}, null]) {
          // with a fallback, and without one
          for (const withFallback of [true, false]) {
            const of = (opts: Opts | undefined) =>
              ({ ...(withFallback ? opts : {}), forceFallback }) as never;
            for (const [what, call] of calls(pk, sk, of)) {
              await assertRejects(
                call,
                HybridKemError,
                "forceFallback must be a boolean",
                `${what}: ${forceFallback}`,
              );
            }
          }
        }
      });

      it("should reject forceFallback without a fallback", async () => {
        const [pk, sk] = await generate();
        const of = () => ({ forceFallback: true }) as never;
        for (const [what, call] of calls(pk, sk, of)) {
          await assertRejects(
            call,
            HybridKemError,
            "forceFallback needs the option fallback",
            what,
          );
        }
      });

      it("should take false and undefined for no forceFallback", async () => {
        const [pk, sk] = await generate();
        for (const forceFallback of [false, undefined]) {
          const of = (opts: Opts | undefined) =>
            ({ ...opts, forceFallback }) as never;
          for (const [, call] of calls(pk, sk, of)) {
            await call();
          }
        }
      });

      it("should reject a fallback which is not the one of the operation", async () => {
        const [pk, sk] = await generate();
        const message =
          `fallback is not the one of ${s.name} for the operation`;
        const other = SUITES.find((o) => o.name !== s.name) as Suite;
        const keyGen = keyGenOptionsOf(s)?.fallback;
        const encap = encapsulatorOptionsOf(s)?.fallback;
        const decap = decapsulatorOptionsOf(s)?.fallback;
        const wrong: [string, unknown[]][] = [
          // of another hybrid KEM, of another operation, and of ML-KEM
          ["generate", [keyGenOptionsOf(other)?.fallback, encap, s.pq.keyGen]],
          ["derive", [keyGenOptionsOf(other)?.fallback, decap, s.pq.keyGen]],
          [
            "createEncapsulator",
            [encapsulatorOptionsOf(other)?.fallback, keyGen, decap, s.pq.encap],
          ],
          [
            "createDecapsulator",
            [decapsulatorOptionsOf(other)?.fallback, keyGen, encap, s.pq.decap],
          ],
        ];
        // what is no fallback at all
        const never = [null, "yes", 1, true, {}, { alg: s.name }, () => {}];
        for (const [what, fallbacks] of wrong) {
          for (const fallback of [...fallbacks, ...never]) {
            for (const forceFallback of [undefined, true]) {
              const of = () => ({ fallback, forceFallback }) as never;
              const call = calls(pk, sk, of).find(([name]) => name === what);
              await assertRejects(
                call![1],
                HybridKemError,
                message,
                `${what}: ${String(fallback)}`,
              );
            }
          }
        }
      });

      it("should read each option once", async () => {
        const [pk, sk] = await generate();
        for (const forceFallback of [undefined, false, true]) {
          const reads = { fallback: 0, forceFallback: 0 };
          const of = (opts: Opts | undefined) =>
            ({
              get fallback() {
                reads.fallback++;
                return opts?.fallback;
              },
              get forceFallback() {
                reads.forceFallback++;
                return forceFallback;
              },
            }) as never;
          for (const [what, call] of calls(pk, sk, of)) {
            reads.fallback = reads.forceFallback = 0;
            await call();
            assertEquals(reads, { fallback: 1, forceFallback: 1 }, what);
          }
        }
      });

      it("should say which hybrid KEM a fallback is of", () => {
        assertEquals(keyGenOptionsOf(s)?.fallback?.alg, s.name);
        assertEquals(encapsulatorOptionsOf(s)?.fallback?.alg, s.name);
        assertEquals(decapsulatorOptionsOf(s)?.fallback?.alg, s.name);
      });
    });
  });
});
