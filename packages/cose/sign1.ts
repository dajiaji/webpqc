/** Single-signer COSE messages (RFC 9052, Section 4).
 * @module
 */
export { CoseError } from "./src/errors.ts";
export type { CborValue, Label } from "./src/cbor.ts";
export {
  decodeCoseSign1Header,
  signCoseSign1,
  verifyCoseSign1,
} from "./src/sign1.ts";
export type {
  CoseDecodeOptions,
  CoseHeader,
  CoseHeaders,
  CoseSign1Result,
  CoseSign1SignOptions,
  CoseSign1VerifyOptions,
  CoseSigner,
  CoseVerifier,
} from "./src/sign1.ts";
