import type { ResourceBindingOptions } from "./resourceBinding.js";
import type { BearerIntrospectionOptions } from "@keycardai/oauth/bearerIntrospection";
// =============================================================================
// Environment Bindings
// =============================================================================

export interface KeycardEnv {
  /** Keycard Zone URL (issuer) for JWKS discovery and metadata. */
  KEYCARD_ISSUER: string;

  // Option A: Client credentials (client_id + client_secret)
  KEYCARD_CLIENT_ID?: string;
  KEYCARD_CLIENT_SECRET?: string;

  // Option B: Web identity (private_key_jwt — no client secret needed)
  KEYCARD_PRIVATE_KEY?: string;

  /** Upstream resource URL for token exchange (e.g. "https://api.github.com"). */
  KEYCARD_RESOURCE_URL?: string;
}

// =============================================================================
// Auth Info (mirrors @modelcontextprotocol/sdk AuthInfo without the dependency)
// =============================================================================

/**
 * Verified bearer token for a Worker request.
 *
 * The identity fields answer different questions, so key on the right one:
 *
 * - `clientId`: the OAuth client that authenticated. Names the credential,
 *   which rotates, not the application.
 * - `keycardAppId`: the stable Keycard application identifier. Key on this to
 *   identify the calling application regardless of grant type or which
 *   credential authenticated.
 * - `subject`: the `sub` claim. The user on a user-present token, the
 *   application on an application token (equal to `keycardAppId` when
 *   `subProfile` is `"app"`).
 * - `subProfile`: `"user"` when a user authorized access, `"app"` when an
 *   application acts on its own behalf.
 *
 * `subProfile` and `keycardAppId` are Keycard claims and are undefined on a
 * token from another issuer.
 */
export interface AuthInfo {
  /**
   * The raw bearer token from the request. `verifyBearerToken` returns a value
   * that `util.inspect` and `console.log` print without it.
   */
  token: string;
  /** The client_id claim from the JWT. */
  clientId: string;
  /** Scopes granted to this token. */
  scopes: string[];
  /** Token expiration (Unix seconds). */
  expiresAt?: number;
  /** The audience/resource URL the token is intended for. */
  resource?: URL;
  /** JWT subject claim — critical for per-user cache keying in shared isolates. */
  subject?: string;
  /** The sub_profile claim: "user" or "app". */
  subProfile?: string;
  /** The keycard_app_id claim: the stable Keycard application identifier. */
  keycardAppId?: string;
  /** Verified JWT audiences. */
  aud?: string[];
  /** The issued actor claim, including any nested actors. */
  act?: Record<string, unknown>;
}

// =============================================================================
// Worker Options
// =============================================================================

export type AuthenticatedFetchHandler<Env extends KeycardEnv = KeycardEnv> = (
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  auth: AuthInfo,
) => Response | Promise<Response>;

export interface KeycardWorkerOptions<Env extends KeycardEnv = KeycardEnv> extends ResourceBindingOptions, BearerIntrospectionOptions {
  /** Signature algorithms accepted by the bearer verifier. */
  algorithms?: readonly string[];
  /**
   * Audience(s) verified tokens must be intended for. Bind this to the
   * Worker's public URL (the resource identifier registered in Keycard) so
   * tokens minted for other resources are rejected even when they share the
   * same issuer.
   */
  audiences?: string | readonly string[];
  /** Selects a zone from the request without reading the bearer token. */
  zoneResolver?: (request: Request) => string | undefined;
  /** Required scopes for bearer auth verification. */
  requiredScopes?: string[];
  /** Scopes advertised in the protected resource metadata. */
  scopesSupported?: string[];
  /** Human-readable resource name for metadata. */
  resourceName?: string;
  /** Documentation URL for the resource. */
  serviceDocumentationUrl?: string;
  /** The authenticated request handler. Only called after successful auth. */
  fetch: AuthenticatedFetchHandler<Env>;
}

// =============================================================================
// Metadata Options
// =============================================================================

export interface MetadataOptions extends ResourceBindingOptions {
  /** Keycard Zone URL (issuer). */
  issuer: string;
  /** Timeout in milliseconds for the metadata request to the issuer (default 10 seconds). */
  timeoutMs?: number;
  /** Scopes supported by this resource. */
  scopesSupported?: string[];
  /** Human-readable resource name. */
  resourceName?: string;
  /** Documentation URL. */
  serviceDocumentationUrl?: string;
  /** Public JWKS to serve at /.well-known/jwks.json (for WebIdentity). */
  publicJwks?: { keys: Record<string, unknown>[] };
}

// =============================================================================
// Bearer Auth Options
// =============================================================================

export interface BearerAuthOptions extends ResourceBindingOptions, BearerIntrospectionOptions {
  /** Signature algorithms accepted by the bearer verifier. */
  algorithms?: readonly string[];
  /**
   * Issuer(s) to trust. Required — tokens whose `iss` is not in this set are
   * rejected before any JWKS lookup. Pass the same Keycard zone URL you
   * advertise in your protected resource metadata.
   */
  issuers: string | readonly string[];
  /**
   * Audience(s) the token must be intended for. When set, tokens must present
   * an `aud` claim containing one of these values.
   */
  audiences?: string | readonly string[];
  /** Selects a zone from the request without reading the bearer token. */
  zoneResolver?: (request: Request) => string | undefined;
  /** Required scopes. Token must have all of these. */
  requiredScopes?: string[];
}
