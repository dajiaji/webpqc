import {
  assertEquals,
  assertNotEquals,
  assertRejects,
  assertStrictEquals,
  assertThrows,
} from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import {
  createHybridKemDecapsulator,
  createHybridKemEncapsulator,
  type CreateKemDecapsulator,
  type CreateKemEncapsulator,
  type CreateTraditionalDecapsulator,
  type CreateTraditionalEncapsulator,
  deriveHybridKemKeyPair,
  type DeriveKemKeyPair,
  type DeriveTraditionalKeyPair,
  generateHybridKemKeyPair,
  HybridKemError,
  type KemCreateOptions,
  type KemEncapOptions,
  type X25519CreateOptions,
} from "../mod.ts";
import { notSupported, restore, stub } from "./subtle.ts";
import {
  bytesToHex,
  hexToBytes,
  PQ_ENCAP_SEED_SIZE,
  PQ_SEED_SIZE,
  referenceDecap,
  sha3_256,
  shake256,
  type Suite,
  SUITES,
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

/**
 * Makes the runtime one which has no hybrid KEM, so that the components do
 * all the work: what they are given is what a test looks at.
 */
function componentsOnly(): void {
  stub("importKey", (name) => name.startsWith("MLKEM"), notSupported);
  stub("generateKey", (name) => name.startsWith("MLKEM"), notSupported);
}

/** A call of a function of a component: its first argument and its options. */
interface Call {
  key: Uint8Array;
  opts: unknown;
}

/** The functions of the components of a hybrid KEM, which tell their calls. */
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
  const derivePq: DeriveKemKeyPair = (seed, opts) => {
    calls.derivePq.push({ key: seed.slice(), opts });
    return s.derivePq(seed, opts);
  };
  const deriveT: DeriveTraditionalKeyPair<X25519CreateOptions> = Object.assign(
    (seed: Uint8Array, opts?: X25519CreateOptions) => {
      calls.deriveT.push({ key: seed.slice(), opts });
      return s.deriveT(seed, opts);
    },
    { hybrid: s.deriveT.hybrid },
  );
  const createPqEncapsulator: CreateKemEncapsulator = async (pk, opts) => {
    calls.createPqEncapsulator.push({ key: pk.slice(), opts });
    const e = await s.createPqEncapsulator(pk, opts);
    return {
      encap: (o?: KemEncapOptions) => {
        calls.encapPq.push(o?.seed?.slice());
        return e.encap(o);
      },
    };
  };
  const createTEncapsulator: CreateTraditionalEncapsulator<
    X25519CreateOptions
  > = Object.assign(
    async (pk: Uint8Array, opts?: X25519CreateOptions) => {
      calls.createTEncapsulator.push({ key: pk.slice(), opts });
      const e = await s.createTEncapsulator(pk, opts);
      return {
        encap: (o?: KemEncapOptions) => {
          calls.encapT.push(o?.seed?.slice());
          return e.encap(o);
        },
      };
    },
    { hybrid: s.createTEncapsulator.hybrid },
  );
  const createPqDecapsulator: CreateKemDecapsulator = async (sk, opts) => {
    calls.createPqDecapsulator.push({ key: sk.slice(), opts });
    const d = await s.createPqDecapsulator(sk, opts);
    return {
      decap: (ct: Uint8Array) => d.decap(ct),
      destroy: () => {
        calls.destroyPq++;
        d.destroy();
      },
    };
  };
  const createTDecapsulator: CreateTraditionalDecapsulator<
    X25519CreateOptions
  > = Object.assign(
    async (seed: Uint8Array, opts?: X25519CreateOptions) => {
      calls.createTDecapsulator.push({ key: seed.slice(), opts });
      const d = await s.createTDecapsulator(seed, opts);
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
  const modes = Object.entries(s.options);

  const derive = (seed: Uint8Array, opts?: X25519CreateOptions) =>
    deriveHybridKemKeyPair(seed, s.derivePq, s.deriveT, opts);
  const generate = (opts?: X25519CreateOptions) =>
    generateHybridKemKeyPair(s.derivePq, s.deriveT, opts);
  const createEncapsulator = (pk: Uint8Array, opts?: X25519CreateOptions) =>
    createHybridKemEncapsulator(
      pk,
      s.createPqEncapsulator,
      s.createTEncapsulator,
      opts,
    );
  const createDecapsulator = (sk: Uint8Array, opts?: X25519CreateOptions) =>
    createHybridKemDecapsulator(
      sk,
      s.createPqDecapsulator,
      s.createTDecapsulator,
      opts,
    );

  const sharedSecret = (
    sk: Uint8Array,
    ct: Uint8Array,
    opts?: X25519CreateOptions,
  ) => referenceDecap(s, sk, ct, opts);

  describe(s.name, () => {
    afterEach(restore);

    for (const [what, opts] of modes) {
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

            const [pk, sk] = await derive(seed, opts);
            assertEquals(bytesToHex(pk), v.encapsulation_key);
            assertEquals(bytesToHex(sk), v.decapsulation_key);

            const sender = await createEncapsulator(pk, opts);
            const [ct, ss] = await sender.encap({
              seed: hexToBytes(v.randomness),
            });
            assertEquals(bytesToHex(ct), v.ciphertext);
            assertEquals(bytesToHex(ss), v.shared_secret);

            const recipient = await createDecapsulator(sk, opts);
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
          const [pk, sk] = await generate(opts);
          assertEquals(pk.length, pkSize);
          assertEquals(sk.length, 32);
          assertEquals(await derive(sk, opts), [pk, sk]);
          const [pk2, sk2] = await generate(opts);
          assertNotEquals(sk2, sk);
          assertNotEquals(pk2, pk);

          const sender = await createEncapsulator(pk, opts);
          const recipient = await createDecapsulator(sk, opts);
          assertEquals(sender.alg, s.name);
          assertEquals(recipient.alg, s.name);
          const [ct, ss] = await sender.encap();
          assertEquals(ct.length, ctSize);
          assertEquals(ss.length, 32);
          assertEquals(await recipient.decap(ct), ss);
          assertEquals(await sharedSecret(sk, ct, opts), ss);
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
          const other = await createDecapsulator(sk2, opts);
          assertNotEquals(await other.decap(ct), ss);
          other.destroy();
        });

        it("should interoperate with the other options", async () => {
          const [pk, sk] = await generate(opts);
          const sender = await createEncapsulator(pk, opts);
          const recipient = await createDecapsulator(sk, opts);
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
          const [pk, sk] = await generate(opts);
          const [ct, ss] = await (await createEncapsulator(pk, opts)).encap();
          const recipient = await createDecapsulator(sk, opts);
          for (const i of [0, s.pqCtSize - 1]) {
            const modified = ct.slice();
            modified[i] ^= 1;
            const rejected = await recipient.decap(modified);
            assertNotEquals(rejected, ss);
            assertEquals(rejected, await sharedSecret(sk, modified, opts));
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
            const [pk, sk] = await generate(opts);
            const sender = await createEncapsulator(pk, opts);
            const recipient = await createDecapsulator(sk, opts);
            const [ct, ss] = await sender.encap();
            const zero = new Uint8Array(32);
            for (const u of LOW_ORDER) {
              const hex = bytesToHex(u);
              // as the X25519 part of a ciphertext
              const modified = ct.slice();
              modified.set(u, s.pqCtSize);
              const expected = sha3_256(
                await (await s.createPqDecapsulator(
                  shake256(sk, PQ_SEED_SIZE),
                )).decap(ct.subarray(0, s.pqCtSize)),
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
              const theirs = await createEncapsulator(weak, opts);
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
                  await (await s.createPqDecapsulator(
                    shake256(sk, PQ_SEED_SIZE),
                  )).decap(ct2.subarray(0, s.pqCtSize)),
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
          const deriving = derive(seedBuf, opts);
          seedBuf.fill(0);
          const [pk, sk] = await deriving;
          assertEquals(sk, seed);
          // The private key is a copy of the seed.
          sk.fill(0);
          assertEquals(seedBuf, sk);
          assertNotEquals(seed, sk);

          const pkBuf = pk.slice();
          const creatingSender = createEncapsulator(pkBuf, opts);
          pkBuf.fill(0);
          const sender = await creatingSender;

          const k = random(encapSeedSize);
          const kBuf = k.slice();
          const encapsulating = sender.encap({ seed: kBuf });
          kBuf.fill(0);
          const [ct, ss] = await encapsulating;
          assertEquals(await sharedSecret(seed, ct, opts), ss);
          assertEquals(
            [ct, ss],
            await (await createEncapsulator(pk, opts)).encap({ seed: k }),
          );

          const skBuf = seed.slice();
          const creatingRecipient = createDecapsulator(skBuf, opts);
          skBuf.fill(0);
          const recipient = await creatingRecipient;

          const ctBuf = ct.slice();
          const decapsulating = recipient.decap(ctBuf);
          ctBuf.fill(0);
          assertEquals(await decapsulating, ss);
          recipient.destroy();
        });

        it("should make decap reject after destroy", async () => {
          const [pk, sk] = await generate(opts);
          const [ct, ss] = await (await createEncapsulator(pk, opts)).encap();
          const message = "the decapsulator has been destroyed";

          // one which has decapsulated, and one which has not
          const used = await createDecapsulator(sk, opts);
          assertEquals(await used.decap(ct), ss);
          const unused = await createDecapsulator(sk, opts);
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
          const recipient = await createDecapsulator(sk, opts);
          const decapsulating = recipient.decap(ct);
          recipient.destroy();
          await assertRejects(() => decapsulating, HybridKemError, message);
        });

        it("should reject what is not a key or a ciphertext", async () => {
          const [pk, sk] = await generate(opts);
          const sender = await createEncapsulator(pk, opts);
          const recipient = await createDecapsulator(sk, opts);
          const [ct] = await sender.encap();
          const cases: [string, number, (v: Uint8Array) => Promise<unknown>][] =
            [
              ["seed", 32, (v) => derive(v, opts)],
              ["pk", pkSize, (v) => createEncapsulator(v, opts)],
              ["sk", 32, (v) => createDecapsulator(v, opts)],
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
          await assertRejects(() => derive(missing, opts), HybridKemError);
          await assertRejects(
            () => createEncapsulator(missing, opts),
            HybridKemError,
          );
          await assertRejects(
            () => createDecapsulator(missing, opts),
            HybridKemError,
          );
          await assertRejects(() => recipient.decap(missing), HybridKemError);
          // and it still decapsulates
          assertEquals((await recipient.decap(ct)).length, 32);
          recipient.destroy();
        });

        it("should reject a public key of ML-KEM which is not valid", async () => {
          const [pk] = await generate(opts);
          // a coefficient which is not reduced (FIPS 203, Section 7.2)
          const bad = pk.slice();
          bad[0] = 0xff;
          bad[1] |= 0x0f;
          await assertRejects(
            () => createEncapsulator(bad, opts),
            HybridKemError,
          );
        });

        it("should not hold the keys where they can be read", async () => {
          const [pk, sk] = await generate(opts);
          const sender = await createEncapsulator(pk, opts);
          const recipient = await createDecapsulator(sk, opts);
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
      // The options which leave everything to the components on every
      // runtime, with the runtime made one which has no hybrid KEM.
      const opts = s.js ?? { useWebCrypto: true };

      // The post-quantum component is given the useWebCrypto of the options
      // alone, in an object without a prototype, and the traditional one the
      // options as they are.
      const assertPqOptions = (given: unknown) => {
        assertEquals(Object.getPrototypeOf(given), null);
        assertEquals(Object.getOwnPropertyNames(given), ["useWebCrypto"]);
        assertStrictEquals(
          (given as KemCreateOptions).useWebCrypto,
          opts.useWebCrypto,
        );
      };

      it("should be given the parts of the keys and the options", async () => {
        componentsOnly();
        const spy = spyOn(s);
        const { calls } = spy;
        const seed = random(32);
        const expanded = shake256(seed, PQ_SEED_SIZE + s.tSeedSize);
        const seedPq = expanded.subarray(0, PQ_SEED_SIZE);
        const seedT = expanded.subarray(PQ_SEED_SIZE);

        // expandDecapsKeyG: the seed of each component, of SHAKE256
        const [pk, sk] = await deriveHybridKemKeyPair(
          seed,
          spy.derivePq,
          spy.deriveT,
          opts,
        );
        assertEquals(calls.derivePq.length, 1);
        assertEquals(calls.deriveT.length, 1);
        assertEquals(calls.derivePq[0].key, seedPq);
        assertEquals(calls.deriveT[0].key, seedT);
        assertPqOptions(calls.derivePq[0].opts);
        assertStrictEquals(calls.deriveT[0].opts, opts);
        assertEquals(pk, await derive(seed, opts).then(([k]) => k));

        // the public key of each component
        const sender = await createHybridKemEncapsulator(
          pk,
          spy.createPqEncapsulator,
          spy.createTEncapsulator,
          opts,
        );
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
        assertPqOptions(calls.createPqEncapsulator[0].opts);
        assertStrictEquals(calls.createTEncapsulator[0].opts, opts);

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
        const recipient = await createHybridKemDecapsulator(
          sk,
          spy.createPqDecapsulator,
          spy.createTDecapsulator,
          opts,
        );
        await Promise.all([recipient.decap(ct), recipient.decap(ct)]);
        await recipient.decap(ct);
        assertEquals(calls.createPqDecapsulator.length, 1);
        assertEquals(calls.createTDecapsulator.length, 1);
        assertEquals(calls.createPqDecapsulator[0].key, seedPq);
        assertEquals(calls.createTDecapsulator[0].key, seedT);
        assertPqOptions(calls.createPqDecapsulator[0].opts);
        assertStrictEquals(calls.createTDecapsulator[0].opts, opts);

        // and they are destroyed with it
        assertEquals([calls.destroyPq, calls.destroyT], [0, 0]);
        recipient.destroy();
        assertEquals([calls.destroyPq, calls.destroyT], [1, 1]);
      });

      it("should be given no options if there are none", async () => {
        componentsOnly();
        const spy = spyOn(s);
        const [pk, sk] = await generateHybridKemKeyPair(
          spy.derivePq,
          spy.deriveT,
        );
        const sender = await createHybridKemEncapsulator(
          pk,
          spy.createPqEncapsulator,
          spy.createTEncapsulator,
        );
        const recipient = await createHybridKemDecapsulator(
          sk,
          spy.createPqDecapsulator,
          spy.createTDecapsulator,
        );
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
          assertEquals(calls.length, 1);
          assertStrictEquals(calls[0].opts, undefined);
        }
      });

      it("should be any KEM whose keys and ciphertexts are of the sizes", async () => {
        componentsOnly();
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

        const seed = random(32);
        const expanded = shake256(seed, PQ_SEED_SIZE + s.tSeedSize);
        const [pk, sk] = await deriveHybridKemKeyPair(
          seed,
          derivePq,
          s.deriveT,
          opts,
        );
        const pkPq = shake256(expanded.subarray(0, PQ_SEED_SIZE), s.pqPkSize);
        const t = await s.createTDecapsulator(
          expanded.subarray(PQ_SEED_SIZE),
          opts,
        );
        assertEquals(pk, concat(pkPq, t.publicKey));
        assertEquals(sk, seed);

        const sender = await createHybridKemEncapsulator(
          pk,
          createPqEncapsulator,
          s.createTEncapsulator,
          opts,
        );
        const recipient = await createHybridKemDecapsulator(
          sk,
          createPqDecapsulator,
          s.createTDecapsulator,
          opts,
        );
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
              await t.decap(ctT),
              ctT,
              t.publicKey,
              label,
            ),
          );
          assertEquals(await recipient.decap(ct), ss);
        }
        recipient.destroy();
        t.destroy();
      });

      it("should be those of one hybrid KEM", async () => {
        componentsOnly();
        const message = `the components are not those of ${s.name}`;
        // the other parameter set of ML-KEM
        await assertRejects(
          () =>
            deriveHybridKemKeyPair(
              random(32),
              s.deriveOtherPq,
              s.deriveT,
              opts,
            ),
          HybridKemError,
          message,
        );
        const [pk, sk] = await derive(random(32), opts);
        // which rejects the public key and the ciphertext, of other sizes
        await assertRejects(
          () =>
            createHybridKemEncapsulator(
              pk,
              s.createOtherPqEncapsulator,
              s.createTEncapsulator,
              opts,
            ),
          HybridKemError,
        );
        const [ct] = await (await createEncapsulator(pk, opts)).encap();
        const recipient = await createHybridKemDecapsulator(
          sk,
          s.createOtherPqDecapsulator,
          s.createTDecapsulator,
          opts,
        );
        await assertRejects(() => recipient.decap(ct), HybridKemError);
        recipient.destroy();

        // a traditional component of another hybrid KEM
        const other = SUITES.find((o) => o.tPkSize !== s.tPkSize) as Suite;
        await assertRejects(
          () =>
            deriveHybridKemKeyPair(
              random(32),
              s.derivePq,
              Object.assign(
                (seed: Uint8Array) =>
                  other.deriveT(seed.subarray(0, other.tSeedSize)),
                { hybrid: s.deriveT.hybrid },
              ),
              opts,
            ),
          HybridKemError,
          other.tSeedSize <= s.tSeedSize ? message : undefined,
        );
      });

      it("should give a ciphertext and a public key of the sizes", async () => {
        componentsOnly();
        const message = `the components are not those of ${s.name}`;
        const [pk, sk] = await derive(random(32), opts);
        const short = (v: Uint8Array) => v.subarray(1);

        // a ciphertext of the post-quantum component
        const pq = await createHybridKemEncapsulator(
          pk,
          async (key, o) => {
            const e = await s.createPqEncapsulator(key, o);
            return {
              encap: async (eo?: KemEncapOptions) => {
                const [ct, ss] = await e.encap(eo);
                return [short(ct), ss] as [Uint8Array, Uint8Array];
              },
            };
          },
          s.createTEncapsulator,
          opts,
        );
        await assertRejects(() => pq.encap(), HybridKemError, message);

        // one of the traditional component
        const t = await createHybridKemEncapsulator(
          pk,
          s.createPqEncapsulator,
          Object.assign(
            async (key: Uint8Array, o?: X25519CreateOptions) => {
              const e = await s.createTEncapsulator(key, o);
              return {
                encap: async (eo?: KemEncapOptions) => {
                  const [ct, ss] = await e.encap(eo);
                  return [short(ct), ss] as [Uint8Array, Uint8Array];
                },
              };
            },
            { hybrid: s.createTEncapsulator.hybrid },
          ),
          opts,
        );
        await assertRejects(() => t.encap(), HybridKemError, message);

        // a public key of the traditional component
        for (
          const publicKey of [
            (v: Uint8Array) => short(v),
            (v: Uint8Array) => Array.from(v) as unknown as Uint8Array,
            () => undefined as unknown as Uint8Array,
          ]
        ) {
          let destroyed = 0;
          await assertRejects(
            () =>
              createHybridKemDecapsulator(
                sk,
                s.createPqDecapsulator,
                Object.assign(
                  async (seed: Uint8Array, o?: X25519CreateOptions) => {
                    const d = await s.createTDecapsulator(seed, o);
                    return {
                      publicKey: publicKey(d.publicKey),
                      decap: (ct: Uint8Array) => d.decap(ct),
                      destroy: () => {
                        destroyed++;
                        d.destroy();
                      },
                    };
                  },
                  { hybrid: s.createTDecapsulator.hybrid },
                ),
                opts,
              ),
            HybridKemError,
            message,
          );
          // What is created is not left behind.
          assertEquals(destroyed, 1);
        }
      });

      it("should have the function of the traditional one tell the hybrid KEM", async () => {
        const message =
          "the function of the traditional component must be one of a hybrid KEM";
        const [pk, sk] = await generate(opts);
        for (
          const bad of [
            // a function of the post-quantum component
            s.derivePq,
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
          await assertRejects(
            () =>
              deriveHybridKemKeyPair(
                random(32),
                s.derivePq,
                bad as unknown as typeof s.deriveT,
                opts,
              ),
            HybridKemError,
            message,
          );
          await assertRejects(
            () =>
              generateHybridKemKeyPair(
                s.derivePq,
                bad as unknown as typeof s.deriveT,
                opts,
              ),
            HybridKemError,
            message,
          );
          await assertRejects(
            () =>
              createHybridKemEncapsulator(
                pk,
                s.createPqEncapsulator,
                bad as unknown as typeof s.createTEncapsulator,
                opts,
              ),
            HybridKemError,
            message,
          );
          await assertRejects(
            () =>
              createHybridKemDecapsulator(
                sk,
                s.createPqDecapsulator,
                bad as unknown as typeof s.createTDecapsulator,
                opts,
              ),
            HybridKemError,
            message,
          );
        }
      });

      it("should have their errors wrapped", async () => {
        componentsOnly();
        const [pk, sk] = await generate(opts);
        const failing = () => Promise.reject(new TypeError("broken"));
        const throwing = () => {
          throw new RangeError("broken");
        };
        for (const bad of [failing, throwing]) {
          const e = await assertRejects(
            () => deriveHybridKemKeyPair(random(32), bad, s.deriveT, opts),
            HybridKemError,
            "broken",
          );
          assertEquals(e.name, "HybridKemError");
          await assertRejects(
            () => generateHybridKemKeyPair(bad, s.deriveT, opts),
            HybridKemError,
            "broken",
          );
          await assertRejects(
            () =>
              createHybridKemEncapsulator(
                pk,
                bad,
                s.createTEncapsulator,
                opts,
              ),
            HybridKemError,
            "broken",
          );
          await assertRejects(
            () =>
              createHybridKemDecapsulator(
                sk,
                bad,
                s.createTDecapsulator,
                opts,
              ),
            HybridKemError,
            "broken",
          );
          // what is not a function at all
          await assertRejects(
            () =>
              createHybridKemEncapsulator(
                pk,
                undefined as unknown as CreateKemEncapsulator,
                s.createTEncapsulator,
                opts,
              ),
            HybridKemError,
          );
        }
      });
    });

    describe("useWebCrypto", () => {
      it("should reject an invalid option", async () => {
        const [pk, sk] = await generate();
        for (const useWebCrypto of ["yes", "false", 1, 0, {}]) {
          const invalid = { ...s.js, useWebCrypto } as X25519CreateOptions;
          const message = 'useWebCrypto must be a boolean or "auto"';
          await assertRejects(
            () => derive(random(32), invalid),
            HybridKemError,
          );
          await assertRejects(() => generate(invalid), HybridKemError);
          await assertRejects(
            () => createEncapsulator(pk, invalid),
            HybridKemError,
            message,
          );
          await assertRejects(
            () => createDecapsulator(sk, invalid),
            HybridKemError,
            message,
          );
        }
      });

      it("should reject an invalid option by itself", async () => {
        // components which take whatever they are given
        const [pk, sk] = await generate();
        const spy = spyOn(s);
        const lenient = { ...s.js, useWebCrypto: undefined };
        const createTEncapsulator = Object.assign(
          (key: Uint8Array) => s.createTEncapsulator(key, lenient),
          { hybrid: s.createTEncapsulator.hybrid },
        );
        const createTDecapsulator = Object.assign(
          (seed: Uint8Array) => s.createTDecapsulator(seed, lenient),
          { hybrid: s.createTDecapsulator.hybrid },
        );
        const invalid = {
          useWebCrypto: "yes",
        } as unknown as X25519CreateOptions;
        const message = 'useWebCrypto must be a boolean or "auto"';
        await assertRejects(
          () =>
            createHybridKemEncapsulator(
              pk,
              (key) => s.createPqEncapsulator(key),
              createTEncapsulator,
              invalid,
            ),
          HybridKemError,
          message,
        );
        await assertRejects(
          () =>
            createHybridKemDecapsulator(
              sk,
              (seed) => s.createPqDecapsulator(seed),
              createTDecapsulator,
              invalid,
            ),
          HybridKemError,
          message,
        );
        assertEquals(spy.calls.createPqEncapsulator.length, 0);
      });

      it("should reject false for a component which is not in TypeScript", async () => {
        const [pk, sk] = await generate();
        const opts = { useWebCrypto: false };
        const message = s.js === undefined
          ? "needs the Web Cryptography API"
          : "X25519 of the Web Cryptography API is not available: pass the option x25519";
        await assertRejects(
          () => derive(random(32), opts),
          HybridKemError,
          message,
        );
        await assertRejects(() => generate(opts), HybridKemError, message);
        await assertRejects(
          () => createEncapsulator(pk, opts),
          HybridKemError,
          message,
        );
        // when it is created, not when it first decapsulates
        await assertRejects(
          () => createDecapsulator(sk, opts),
          HybridKemError,
          message,
        );
      });
    });
  });
});
