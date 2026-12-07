import { ConfigurationError } from "../errors.js";

export const ML_DSA_PUBLIC_KEY_BYTES = {
  "ML-DSA-44": 1312,
  "ML-DSA-65": 1952,
  "ML-DSA-87": 2592,
} as const;

export type MlDsaAlgorithm = keyof typeof ML_DSA_PUBLIC_KEY_BYTES;

export const DEFAULT_JWT_ALGORITHMS = ["RS256"] as const;
export const SUPPORTED_JWT_ALGORITHMS = [
  ...DEFAULT_JWT_ALGORITHMS, "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
] as const;
export type JwtAlgorithm = typeof SUPPORTED_JWT_ALGORITHMS[number];

export function isJwtAlgorithm(alg: unknown): alg is JwtAlgorithm {
  return SUPPORTED_JWT_ALGORITHMS.some((supported) => supported === alg);
}

export const RSA_IMPORT_PARAMS = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
export const EC_IMPORT_PARAMS = { name: "ECDSA", namedCurve: "P-256" };

export function keyMatchesAlgorithm(key: CryptoKey, alg: JwtAlgorithm): boolean {
  switch (alg) {
    case "RS256":
      return key.algorithm.name === RSA_IMPORT_PARAMS.name &&
        (key.algorithm as RsaHashedKeyAlgorithm).hash?.name === RSA_IMPORT_PARAMS.hash;
    case "ES256":
      return key.algorithm.name === EC_IMPORT_PARAMS.name &&
        (key.algorithm as EcKeyAlgorithm).namedCurve === EC_IMPORT_PARAMS.namedCurve;
    default:
      return key.algorithm.name === alg;
  }
}

export function importMlDsaPublicKey(
  subtle: SubtleCrypto,
  alg: MlDsaAlgorithm,
  raw: ArrayBuffer,
): Promise<CryptoKey> {
  // The WebCrypto raw-public format is not yet in TypeScript's DOM types.
  return subtle.importKey("raw-public" as "raw", raw, alg, true, ["verify"]);
}

const mlDsaSupport = new WeakMap<SubtleCrypto, Map<MlDsaAlgorithm, Promise<boolean>>>();

export function mlDsaUnsupported(alg: MlDsaAlgorithm): ConfigurationError {
  return new ConfigurationError(`JWT verification for "${alg}" requires ML-DSA support in WebCrypto.`);
}

export async function supportsMlDsa(alg: MlDsaAlgorithm): Promise<boolean> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return false;

  let probes = mlDsaSupport.get(subtle);
  if (!probes) {
    probes = new Map();
    mlDsaSupport.set(subtle, probes);
  }
  let probe = probes.get(alg);
  if (!probe) {
    probe = (async () => {
      try {
        await importMlDsaPublicKey(subtle, alg, new ArrayBuffer(ML_DSA_PUBLIC_KEY_BYTES[alg]));
        return true;
      } catch (error) {
        if (error && typeof error === "object" && "name" in error &&
          (error.name === "TypeError" || error.name === "NotSupportedError")) {
          return false;
        }
        throw error;
      }
    })();
    probes.set(alg, probe);
  }
  return probe;
}
