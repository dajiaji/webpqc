// The encryption of the version 5: AES-256-CTR and HMAC-SHA384, with keys
// which HKDF-SHA384 derives, as the one of the version 3. All of them are
// the ones of the Web Cryptography API.
//
// This module has nothing but function declarations, as ../bytes.ts.

import { asciiOf, concat } from "../bytes.ts";
import { equalBytes } from "../equal.ts";
import { KEY_SIZE } from "../local/key.ts";
import { pae } from "../pae.ts";

/** The size of the authentication tag, in octets. */
export const V5_TAG_SIZE = 48;

/**
 * Imports a key of 32 octets as the input keying material of HKDF, which
 * cannot be exported.
 */
export async function importV5(
  key: Uint8Array,
): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    "raw",
    key as BufferSource,
    "HKDF",
    false,
    ["deriveBits"],
  );
}

/**
 * HKDF-SHA384 of the key with no salt, 48 octets in length: the info is the
 * label and the nonce of the token.
 */
async function derive(
  key: CryptoKey,
  label: string,
  nonce: Uint8Array,
): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-384",
        // No salt is a salt of zeros, which is what an empty one is in HMAC.
        salt: new Uint8Array(0),
        info: concat(asciiOf(label), nonce) as BufferSource,
      },
      key,
      384,
    ),
  );
}

/**
 * Encrypts, or decrypts, with AES-256-CTR: the key is the first 32 octets of
 * what is derived, and the initial counter block the last 16.
 */
async function crypt(
  key: CryptoKey,
  nonce: Uint8Array,
  data: Uint8Array,
): Promise<Uint8Array> {
  // Nothing to encrypt, which not every runtime may take.
  if (data.length === 0) {
    return new Uint8Array(0);
  }
  const tmp = await derive(key, "paseto-encryption-key", nonce);
  const ek = tmp.slice(0, 32);
  const counter = tmp.slice(32);
  tmp.fill(0);
  try {
    const aes = await crypto.subtle.importKey(
      "raw",
      ek as BufferSource,
      "AES-CTR",
      false,
      ["encrypt"],
    );
    // The whole block is the counter, a big-endian integer of 128 bits
    // (AES-256-CTR Counter Encoding of the specification).
    return new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-CTR", counter: counter as BufferSource, length: 128 },
        aes,
        data as BufferSource,
      ),
    );
  } finally {
    ek.fill(0);
    counter.fill(0);
  }
}

/** HMAC-SHA384 of what is authenticated, with the key which is derived. */
async function tagOf(
  key: CryptoKey,
  header: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  footer: Uint8Array,
  implicit: Uint8Array,
): Promise<Uint8Array> {
  const ak = await derive(key, "paseto-auth-key-for-aead", nonce);
  try {
    const hmac = await crypto.subtle.importKey(
      "raw",
      ak as BufferSource,
      { name: "HMAC", hash: "SHA-384" },
      false,
      ["sign"],
    );
    return new Uint8Array(
      await crypto.subtle.sign(
        "HMAC",
        hmac,
        pae([header, nonce, ciphertext, footer, implicit]) as BufferSource,
      ),
    );
  } finally {
    ak.fill(0);
  }
}

/**
 * Encrypts a payload (Encrypt of the version 5).
 *
 * @param key The key, as {@link importV5} gives it.
 * @param header "v5.local." in ASCII.
 * @param nonce The nonce of 32 octets, which is random.
 * @returns The nonce, the ciphertext and the tag.
 */
export async function sealV5(
  key: CryptoKey,
  header: Uint8Array,
  nonce: Uint8Array,
  payload: Uint8Array,
  footer: Uint8Array,
  implicit: Uint8Array,
): Promise<Uint8Array> {
  const c = await crypt(key, nonce, payload);
  return concat(
    nonce,
    c,
    await tagOf(key, header, nonce, c, footer, implicit),
  );
}

/**
 * Decrypts a body (Decrypt of the version 5).
 *
 * @param key The key, as {@link importV5} gives it.
 * @param header "v5.local." in ASCII.
 * @param body The nonce, the ciphertext and the tag: at least 80 octets.
 * @returns The payload, or undefined if the tag is not valid.
 */
export async function openV5(
  key: CryptoKey,
  header: Uint8Array,
  body: Uint8Array,
  footer: Uint8Array,
  implicit: Uint8Array,
): Promise<Uint8Array | undefined> {
  const nonce = body.subarray(0, KEY_SIZE);
  // A copy, as it is given to the runtime.
  const c = body.slice(KEY_SIZE, body.length - V5_TAG_SIZE);
  const tag = body.subarray(body.length - V5_TAG_SIZE);
  // Nothing is decrypted before the tag is checked, in constant time.
  const expected = await tagOf(key, header, nonce, c, footer, implicit);
  if (!equalBytes(tag, expected)) {
    return undefined;
  }
  return await crypt(key, nonce, c);
}

/**
 * Nothing to erase: the key is in the runtime, which gives it up with the
 * instance.
 */
export function eraseV5(_key: CryptoKey): void {}
