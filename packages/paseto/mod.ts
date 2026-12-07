/**
 * PASETO (Platform-Agnostic Security Tokens) for post-quantum cryptography:
 * the versions 5 and 6.
 *
 * It has what the modules `@webpqc/paseto/v5`, `@webpqc/paseto/v6` and
 * `@webpqc/paseto/claims` have:
 *
 * - Version 5: "v5.local", which is encrypted with AES-256-CTR and
 *   authenticated with HMAC-SHA384, and "v5.public", which is signed with
 *   ML-DSA-87.
 * - Version 6: "v6.local", which is encrypted with XChaCha20 and
 *   authenticated with BLAKE2b, and "v6.public", which is signed with
 *   ML-DSA-44.
 * - The claims: tokens whose payload is a JSON object of claims.
 *
 * @module
 */

export * from "./v5.ts";
export * from "./v6.ts";
export * from "./claims.ts";
