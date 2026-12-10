import { ConfigurationError } from "@keycardai/oauth/errors";

const PUBLIC_KEY_BYTES = new Map<string, number>([
  ["ML-DSA-44", 1312],
  ["ML-DSA-65", 1952],
  ["ML-DSA-87", 2592],
]);

const standaloneChecks = new Map<string, Promise<boolean>>();

export async function checkStandaloneAlgorithmSupport(algorithms?: readonly string[]): Promise<boolean> {
  const mlDsa = [...new Set(algorithms)].filter((algorithm) => PUBLIC_KEY_BYTES.has(algorithm)).sort();
  if (!mlDsa.length) return true;
  const cacheKey = mlDsa.join(",");
  let check = standaloneChecks.get(cacheKey);
  if (!check) {
    check = Promise.resolve().then(() => requireAlgorithmSupport(mlDsa)!()).catch((error: unknown) => {
      console.error(error);
      return false;
    });
    standaloneChecks.set(cacheKey, check);
  }
  return check;
}

export function requireAlgorithmSupport(algorithms?: readonly string[]): (() => Promise<boolean>) | undefined {
  const mlDsa = [...new Set(algorithms)].filter((algorithm) => PUBLIC_KEY_BYTES.has(algorithm));
  if (!mlDsa.length) return;
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new ConfigurationError("ML-DSA bearer verification requires WebCrypto.");

  let check: Promise<boolean> | undefined;
  return () => check ??= (async () => {
    for (const algorithm of mlDsa) {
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
  })();
}
