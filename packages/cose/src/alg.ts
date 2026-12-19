import { CoseError } from "./errors.ts";

/** AKP parameters for a supported signature algorithm. */
export interface AkpAlgorithm {
  readonly alg: string;
  readonly id: number;
  readonly pubSize: number;
  readonly privSize: number;
  readonly sigSize: number;
}

/** ML-DSA-44 (RFC 9964). */
export const ML_DSA_44: AkpAlgorithm = {
  alg: "ML-DSA-44",
  id: -48,
  pubSize: 1312,
  privSize: 32,
  sigSize: 2420,
};
/** ML-DSA-65 (RFC 9964). */
export const ML_DSA_65: AkpAlgorithm = {
  alg: "ML-DSA-65",
  id: -49,
  pubSize: 1952,
  privSize: 32,
  sigSize: 3309,
};
/** ML-DSA-87 (RFC 9964). */
export const ML_DSA_87: AkpAlgorithm = {
  alg: "ML-DSA-87",
  id: -50,
  pubSize: 2592,
  privSize: 32,
  sigSize: 4627,
};
/** Provisional identifier from draft-ietf-cose-sphincs-plus-12. */
export const SLH_DSA_SHAKE_128S: AkpAlgorithm = {
  alg: "SLH-DSA-SHAKE-128s",
  id: -62,
  pubSize: 32,
  privSize: 64,
  sigSize: 7856,
};
/** Experimental padded Falcon from draft-ietf-cose-falcon-07, Appendix A. */
export const FN_DSA_512: AkpAlgorithm = {
  alg: "FN-DSA-512",
  id: -59,
  pubSize: 897,
  privSize: 1281,
  sigSize: 666,
};
/** Experimental padded Falcon from draft-ietf-cose-falcon-07, Appendix A. */
export const FN_DSA_1024: AkpAlgorithm = {
  alg: "FN-DSA-1024",
  id: -60,
  pubSize: 1793,
  privSize: 2305,
  sigSize: 1280,
};

export function algorithm(name: string): AkpAlgorithm {
  switch (name) {
    case ML_DSA_44.alg:
      return ML_DSA_44;
    case ML_DSA_65.alg:
      return ML_DSA_65;
    case ML_DSA_87.alg:
      return ML_DSA_87;
    case SLH_DSA_SHAKE_128S.alg:
      return SLH_DSA_SHAKE_128S;
    case FN_DSA_512.alg:
      return FN_DSA_512;
    case FN_DSA_1024.alg:
      return FN_DSA_1024;
    default:
      throw new CoseError("unsupported signature algorithm");
  }
}
