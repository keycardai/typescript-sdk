import { assertMetadataIssuer, fetchAuthorizationServerMetadata, type OAuthAuthorizationServerMetadata } from "./discovery.js";
import { ConfigurationError, HTTPError, OAuthError, ResponseBodyTooLargeError, TokenEndpointDiscoveryError } from "./errors.js";
import { isTransientMetadataFailure, MetadataRetry } from "./metadataRetry.js";
import { assertAuthorizationServerUrl } from "./origin.js";

export const DEFAULT_DISCOVERY_TTL_MS = 60 * 60 * 1000;
export const DEFAULT_NEGATIVE_TTL_MS = 60 * 1000;
export const DEFAULT_FETCH_TIMEOUT_MS = 10_000;

export interface TokenEndpointCacheOptions {
  /** Cache lifetime for the discovered token endpoint. Default: 1 hour. */
  discoveryTtlMs?: number;
  /**
   * Longest a deterministic discovery failure (4xx other than 429, issuer
   * mismatch, malformed metadata, missing `token_endpoint`) is remembered.
   * Never exceeds `discoveryTtlMs`; 0 disables negative caching. Default: 1 minute.
   */
  negativeTtlMs?: number;
}

export interface TokenEndpointOptions extends TokenEndpointCacheOptions {
  /** Pre-discovered metadata. The caller is responsible for refreshing it. */
  metadata?: OAuthAuthorizationServerMetadata;
}

type CacheEntry =
  | { endpoint: string; error?: undefined; expiresAt: number }
  | { endpoint?: undefined; error: TokenEndpointDiscoveryError; expiresAt: number };

/**
 * Resolves and caches an issuer's token endpoint per the base rule that
 * metadata failures are not sticky: success is cached for `discoveryTtlMs`,
 * a transient failure may pace the next fetch, a deterministic failure is remembered
 * for at most `negativeTtlMs`. Concurrent cold-cache callers share one
 * in-flight discovery, which is bounded by an internal timeout rather than
 * any caller's signal so no single caller can poison it for the others.
 */
export class TokenEndpointResolver {
  readonly issuer: string;
  #suppliedEndpoint?: string;
  #discoveryTtlMs: number;
  #negativeTtlMs: number;
  #fetchTimeoutMs: number;
  #cached?: CacheEntry;
  #retry = new MetadataRetry();
  #inflight?: Promise<string>;

  constructor(issuer: string | undefined, options?: TokenEndpointOptions & { fetchTimeoutMs?: number }) {
    const metadata = options?.metadata;
    const configuredIssuer = issuer ?? metadata?.issuer;
    if (configuredIssuer === undefined) {
      throw new ConfigurationError("An issuer or authorization server metadata is required");
    }
    this.issuer = configuredIssuer;
    if (metadata !== undefined) {
      assertMetadataIssuer(configuredIssuer, metadata, "Token endpoint");
      const endpoint = metadata.token_endpoint;
      if (!endpoint) {
        throw new ConfigurationError("Authorization server metadata has no token_endpoint");
      }
      assertAuthorizationServerUrl(endpoint, "token_endpoint");
      this.#suppliedEndpoint = endpoint;
    }
    this.#discoveryTtlMs = options?.discoveryTtlMs ?? DEFAULT_DISCOVERY_TTL_MS;
    this.#negativeTtlMs = options?.negativeTtlMs ?? DEFAULT_NEGATIVE_TTL_MS;
    this.#fetchTimeoutMs = options?.fetchTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  }

  async resolve(): Promise<string> {
    if (this.#suppliedEndpoint !== undefined) return this.#suppliedEndpoint;
    const cached = this.#cached;
    if (cached && Date.now() < cached.expiresAt) {
      if (cached.error) throw cached.error;
      return cached.endpoint;
    }

    if (this.#inflight) {
      return this.#inflight;
    }
    this.#retry.check(performance.now());

    const promise = (async () => {
      try {
        return await this.#discover();
      } finally {
        this.#inflight = undefined;
      }
    })();
    this.#inflight = promise;
    return promise;
  }

  async #discover(): Promise<string> {
    let tokenEndpoint: string | undefined;
    try {
      const metadata = await fetchAuthorizationServerMetadata(this.issuer, {
        signal: AbortSignal.timeout(this.#fetchTimeoutMs),
      });
      tokenEndpoint = metadata.token_endpoint;
    } catch (cause) {
      if (cause instanceof ConfigurationError) throw cause;
      throw this.#store(
        new TokenEndpointDiscoveryError(
          `Failed to discover token endpoint for "${this.issuer}": ${describe(cause)}`,
          { retryable: !isDeterministicDiscoveryFailure(cause), cause },
        ),
      );
    }

    if (tokenEndpoint === undefined) {
      throw this.#store(
        new TokenEndpointDiscoveryError(
          `Authorization server "${this.issuer}" does not advertise a token_endpoint`,
          { retryable: false },
        ),
      );
    }

    assertAuthorizationServerUrl(tokenEndpoint, "token_endpoint");
    this.#cached = { endpoint: tokenEndpoint, expiresAt: Date.now() + this.#discoveryTtlMs };
    this.#retry.reset();
    return tokenEndpoint;
  }

  #store(error: TokenEndpointDiscoveryError): TokenEndpointDiscoveryError {
    if (error.retryable) {
      this.#retry.record(error, error.cause, performance.now());
    } else if (this.#negativeTtlMs > 0) {
      const ttl = Math.min(this.#negativeTtlMs, this.#discoveryTtlMs);
      this.#cached = { error, expiresAt: Date.now() + ttl };
    }
    return error;
  }
}

/** Transport errors, timeouts, 5xx, 429, and 2xx/429/5xx size overflows are transient; everything the metadata document itself gets wrong is deterministic. */
function isDeterministicDiscoveryFailure(cause: unknown): boolean {
  if (cause instanceof ResponseBodyTooLargeError) {
    return !cause.retryable;
  }
  if (cause instanceof HTTPError) {
    return cause.status !== undefined && !isTransientMetadataFailure(cause);
  }
  return cause instanceof OAuthError || !isTransientMetadataFailure(cause);
}

function describe(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}
