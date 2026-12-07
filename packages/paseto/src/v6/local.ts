// The encryption of the version 6: XChaCha20 and BLAKE2b, as the one of the
// version 4. Neither is in the Web Cryptography API, so both are written
// here, and nothing is awaited.
//
// This module has nothing but function declarations, as ../bytes.ts.

import { asciiOf, concat } from "../bytes.ts";
import { equalBytes } from "../equal.ts";
import { KEY_SIZE } from "../local/key.ts";
import { pae } from "../pae.ts";
import { blake2b } from "./blake2b.ts";
import { xchacha20 } from "./xchacha20.ts";

/** The size of the authentication tag, in octets. */
export const V6_TAG_SIZE = 32;

/**
 * Derives the encryption key and the nonce of XChaCha20, as one array of 56
 * octets: BLAKE2b of the label and the nonce of the token, with the key.
 */
function encryptionKeyOf(key: Uint8Array, nonce: Uint8Array): Uint8Array {
  const info = concat(asciiOf("paseto-encryption-key"), nonce);
  return blake2b(key, info, 56);
}

/**
 * Derives the authentication key, and gives the tag: BLAKE2b of what is
 * authenticated, with the key.
 */
function tagOf(
  key: Uint8Array,
  header: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  footer: Uint8Array,
  implicit: Uint8Array,
): Uint8Array {
  const info = concat(asciiOf("paseto-auth-key-for-aead"), nonce);
  const ak = blake2b(key, info, 32);
  const tag = blake2b(
    ak,
    pae([header, nonce, ciphertext, footer, implicit]),
    V6_TAG_SIZE,
  );
  ak.fill(0);
  return tag;
}

/**
 * Encrypts a payload (Encrypt of the version 6).
 *
 * @param key The key of 32 octets.
 * @param header "v6.local." in ASCII.
 * @param nonce The nonce of 32 octets, which is random.
 * @returns The nonce, the ciphertext and the tag.
 */
export function sealV6(
  key: Uint8Array,
  header: Uint8Array,
  nonce: Uint8Array,
  payload: Uint8Array,
  footer: Uint8Array,
  implicit: Uint8Array,
): Uint8Array {
  const ek = encryptionKeyOf(key, nonce);
  const c = xchacha20(ek.subarray(0, 32), ek.subarray(32), payload);
  ek.fill(0);
  return concat(nonce, c, tagOf(key, header, nonce, c, footer, implicit));
}

/**
 * Decrypts a body (Decrypt of the version 6).
 *
 * @param key The key of 32 octets.
 * @param header "v6.local." in ASCII.
 * @param body The nonce, the ciphertext and the tag: at least 64 octets.
 * @returns The payload, or undefined if the tag is not valid.
 */
export function openV6(
  key: Uint8Array,
  header: Uint8Array,
  body: Uint8Array,
  footer: Uint8Array,
  implicit: Uint8Array,
): Uint8Array | undefined {
  const nonce = body.subarray(0, KEY_SIZE);
  const c = body.subarray(KEY_SIZE, body.length - V6_TAG_SIZE);
  const tag = body.subarray(body.length - V6_TAG_SIZE);
  // Nothing is decrypted before the tag is checked, in constant time.
  if (!equalBytes(tag, tagOf(key, header, nonce, c, footer, implicit))) {
    return undefined;
  }
  const ek = encryptionKeyOf(key, nonce);
  const payload = xchacha20(ek.subarray(0, 32), ek.subarray(32), c);
  ek.fill(0);
  return payload;
}

/** Erases a key which is octets. */
export function eraseV6(key: Uint8Array): void {
  key.fill(0);
}
