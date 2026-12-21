export { FnDsaError } from "./src/errors.ts";
export type {
  FnDsaKeyGenFallback,
  FnDsaKeyGenOptions,
  FnDsaSignerInterface,
  FnDsaSignerOptions,
  FnDsaSignFallback,
  FnDsaVerifierInterface,
  FnDsaVerifierOptions,
  FnDsaVerifyFallback,
} from "./src/interfaces.ts";
export {
  createFnDsa512Signer,
  createFnDsa512Verifier,
  deriveFnDsa512KeyPair,
  fnDsa512KeyGen,
  fnDsa512Sign,
  fnDsa512Verify,
  generateFnDsa512KeyPair,
} from "./src/fnDsa512.ts";
export {
  createFnDsa1024Signer,
  createFnDsa1024Verifier,
  deriveFnDsa1024KeyPair,
  fnDsa1024KeyGen,
  fnDsa1024Sign,
  fnDsa1024Verify,
  generateFnDsa1024KeyPair,
} from "./src/fnDsa1024.ts";
