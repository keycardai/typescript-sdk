import { ConfigurationError } from "@keycardai/oauth/errors";

const PUBLIC_KEY_BYTES = new Map<string, number>([
  ["ML-DSA-44", 1312],
  ["ML-DSA-65", 1952],
  ["ML-DSA-87", 2592],
]);

const checks = new Map<string, Promise<boolean>>();

/**
 * Returns a check that resolves `false` when the runtime cannot verify a
 * configured ML-DSA algorithm. The probe runs once per process for each set
 * of ML-DSA algorithms and logs the configuration error once.
 */
export function requireAlgorithmSupport(algorithms?: readonly string[]): (() => Promise<boolean>) | undefined {
  const mlDsa = [...new Set(algorithms)].filter((algorithm) => PUBLIC_KEY_BYTES.has(algorithm)).sort();
  if (!mlDsa.length) return;
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new ConfigurationError("ML-DSA bearer verification requires WebCrypto.");

  const cacheKey = mlDsa.join(",");
  return () => {
    let check = checks.get(cacheKey);
    if (!check) {
      check = probe(subtle, mlDsa);
      checks.set(cacheKey, check);
    }
    return check;
  };
}

async function probe(subtle: SubtleCrypto, algorithms: readonly string[]): Promise<boolean> {
  for (const algorithm of algorithms) {
    try {
      await subtle.importKey(
        "raw-public" as "raw", new ArrayBuffer(PUBLIC_KEY_BYTES.get(algorithm)!), algorithm, true, ["verify"],
      );
    } catch (cause) {
      const error = new ConfigurationError(`Unable to configure bearer verification for "${algorithm}": WebCrypto ML-DSA support is required.`);
      console.error(error, cause);
      return false;
    }
  }
  return true;
}
