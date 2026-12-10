import { JWKSOAuthKeyring } from "@keycardai/oauth/keyring";
import { JWTVerifier } from "@keycardai/oauth/jwt/verifier";
import { configureBearerIntrospection, createBearerIntrospectionState } from "@keycardai/oauth/bearerIntrospection";
import {
  BadRequestError,
  ConfigurationError,
  UnauthorizedError,
  InvalidTokenError,
  InsufficientScopeError,
  HTTPError,
  OAuthError,
  JWKSError,
  JWKSKeyNotFoundError,
} from "@keycardai/oauth/errors";
import { omitWhenPrinted } from "./printed.js";
import { checkStandaloneAlgorithmSupport } from "./algorithmSupport.js";
import type { AuthInfo, BearerAuthOptions } from "./types.js";
import {
  bearerChallenge, metadataChallenge, requestTarget, resolveResourceBinding, validateAudience, validateZoneResolver,
  warnStatelessLegacy, zoneIssuers,
} from "./resourceBinding.js";

// Module-level shared keyring. The keyring caches JWKS responses per
// (issuer, kid) with a TTL. Each `verifyBearerToken` call constructs a
// fresh `JWTVerifier` around this keyring; that construction is a handful
// of Set literals and is sub-millisecond.
const sharedKeyring = new JWKSOAuthKeyring();
const defaultIntrospectionState = createBearerIntrospectionState();
const introspectionStates = new WeakMap<typeof globalThis.fetch, ReturnType<typeof createBearerIntrospectionState>>();

function introspectionStateFor(transport: BearerAuthOptions["introspectionFetch"]) {
  if (!transport) return defaultIntrospectionState;
  let state = introspectionStates.get(transport);
  if (!state) {
    state = { ...createBearerIntrospectionState(), loggedCauses: defaultIntrospectionState.loggedCauses };
    introspectionStates.set(transport, state);
  }
  return state;
}

/**
 * Constructs the OAuth Protected Resource Metadata URL for WWW-Authenticate headers.
 */
function getResourceMetadataUrl(requestUrl: URL): string {
  return `${requestUrl.origin}/.well-known/oauth-protected-resource`;
}

/**
 * Whether a token's resource belongs to this Worker. An http(s) resource must
 * share the request's origin. Any other resource (a URN such as
 * `urn:my-service` parses as a URL whose origin is "null") cannot be compared
 * to the request, so it must exactly match a configured audience.
 */
function isIntendedResource(
  resource: URL,
  requestUrl: URL,
  audiences: BearerAuthOptions["audiences"],
): boolean {
  if (resource.protocol === "http:" || resource.protocol === "https:") {
    return resource.origin === requestUrl.origin;
  }
  const configured = typeof audiences === "string" ? [audiences] : audiences ?? [];
  return configured.some((audience) => normalizeIdentifier(audience) === resource.href);
}

function normalizeIdentifier(identifier: string): string {
  try {
    return new URL(identifier).href;
  } catch {
    return identifier;
  }
}

/**
 * Verifies a Bearer token from a Workers request.
 *
 * Returns `AuthInfo` on success, or an error `Response` on failure.
 * This is the Workers equivalent of `requireBearerAuth` Express middleware.
 */
export async function verifyBearerToken(
  request: Request,
  options: BearerAuthOptions,
): Promise<AuthInfo | Response> {
  if (!(await checkStandaloneAlgorithmSupport(options.algorithms))) {
    return Response.json({ error: "temporarily_unavailable" }, { status: 503 });
  }
  return verifyRequest(request, options);
}

export async function verifyRequest(
  request: Request,
  options: BearerAuthOptions,
  binding = resolveResourceBinding(options),
  warn = true,
  introspect?: ReturnType<typeof configureBearerIntrospection>,
): Promise<AuthInfo | Response> {
  validateAudience(binding, options.audiences);
  validateZoneResolver(binding, options.zoneResolver);
  if (!introspect && options.introspect) {
    const multiZone = binding.mode === "perZone" || binding.mode === "shared"
      ? binding.entries.size > 1
      : Array.isArray(options.issuers) && new Set(options.issuers).size > 1;
    introspect = configureBearerIntrospection(options, multiZone, introspectionStateFor(options.introspectionFetch));
  }
  const url = new URL(request.url);
  let resourceMetadataUrl: string | undefined;
  let issuers = options.issuers;

  // Catch the common deployment footgun where `KEYCARD_ISSUER` is unset in
  // the Worker's env bindings and flows through as `undefined` despite the
  // type claiming `string`. Fail the request with a clear message instead of
  // crashing inside the verifier construction path.
  const hasIssuers =
    typeof options.issuers === "string"
      ? options.issuers.length > 0
      : Array.isArray(options.issuers) && options.issuers.length > 0;
  if (!hasIssuers) {
    throw new Error(
      "verifyBearerToken: `issuers` is required. When using `createKeycardWorker`, " +
        "ensure the `KEYCARD_ISSUER` env binding is set.",
    );
  }

  if ((binding.mode === "perZone" || binding.mode === "shared") && typeof issuers !== "string") {
    throw new ConfigurationError("Zone resource binding requires a single base issuer URL");
  }
  const configuredIssuers = zoneIssuers(binding, typeof issuers === "string" ? issuers : undefined);
  if (binding.mode === "legacy" && warn) warnStatelessLegacy("verifyBearerToken");

  try {
    const zone = binding.mode === "perZone" ? options.zoneResolver?.(request) : undefined;
    const identifier = binding.mode === "perZone"
      ? (zone ? binding.entries.get(zone) : undefined)
      : binding.mode === "single" || binding.mode === "shared" ? binding.identifier : undefined;
    if (binding.mode === "perZone") {
      if (!zone || !identifier) throw new UnauthorizedError("Unknown resource zone");
      issuers = configuredIssuers.get(zone)!;
    } else if (binding.mode === "shared") {
      issuers = [...configuredIssuers.values()];
    }
    resourceMetadataUrl = binding.mode === "legacy"
      ? getResourceMetadataUrl(url)
      : metadataChallenge(requestTarget(request.url), identifier);
    const credentials = request.headers.get("Authorization");
    if (!credentials) {
      throw new UnauthorizedError("No credentials");
    }

    const [scheme, token, extra] = credentials.split(" ");
    if (!token || (binding.mode !== "legacy" && extra !== undefined)) {
      throw new BadRequestError("Malformed credentials");
    }
    if (scheme.toLowerCase() !== "bearer") {
      throw new InvalidTokenError("Unsupported authentication scheme");
    }

    const verifier = new JWTVerifier(sharedKeyring, {
      issuers,
      audiences: identifier?.value ?? options.audiences,
      algorithms: options.algorithms,
    });
    const claims = await verifier.verify(token);

    const authInfo: AuthInfo = {
      token,
      clientId: typeof claims.client_id === "string" ? claims.client_id : "",
      scopes: typeof claims.scope === "string" ? claims.scope.split(" ").filter(Boolean) : [],
      subject: typeof claims.sub === "string" ? claims.sub : undefined,
      subProfile: typeof claims.sub_profile === "string" ? claims.sub_profile : undefined,
      keycardAppId: typeof claims.keycard_app_id === "string" ? claims.keycard_app_id : undefined,
      aud: typeof claims.aud === "string" ? [claims.aud] : claims.aud ?? [],
      ...(claims.act !== null && typeof claims.act === "object" && !Array.isArray(claims.act)
        ? { act: claims.act as Record<string, unknown> }
        : {}),
    };

    if (typeof claims.aud === "string") {
      try {
        authInfo.resource = new URL(claims.aud);
      } catch {
        // aud is not a URL — skip
      }
    }

    if (typeof claims.exp === "number") {
      authInfo.expiresAt = claims.exp;
    }

    // Check resource audience. An http(s) resource is compared by origin
    // only, since tokens are scoped to a resource server, not a specific path
    // or query string. A URN or other non-http(s) resource has no origin to
    // compare, so it must exactly match a configured audience.
    if (binding.mode === "legacy" && authInfo.resource && !isIntendedResource(authInfo.resource, url, options.audiences)) {
      throw new InvalidTokenError("Token not intended for resource");
    }

    // Check required scopes
    const { requiredScopes = [] } = options;
    if (requiredScopes.length > 0) {
      const hasAllScopes = requiredScopes.every((scope) =>
        authInfo.scopes.includes(scope),
      );
      if (!hasAllScopes) {
        throw new InsufficientScopeError("Insufficient scope");
      }
    }

    // Check expiration
    if (authInfo.expiresAt && authInfo.expiresAt < Date.now() / 1000) {
      throw new InvalidTokenError("Token has expired");
    }

    if (introspect && !await introspect(claims.iss, token)) {
      throw new InvalidTokenError("Token is inactive");
    }

    return omitWhenPrinted(authInfo, "AuthInfo", ["token"]);
  } catch (error) {
    if (error instanceof BadRequestError) {
      return new Response(null, { status: 400 });
    }

    if (error instanceof UnauthorizedError) {
      return new Response(null, {
        status: 401,
        headers: {
          "WWW-Authenticate": bearerChallenge(resourceMetadataUrl),
        },
      });
    }

    if (error instanceof InsufficientScopeError) {
      return new Response(null, {
        status: 403,
        headers: {
          "WWW-Authenticate": bearerChallenge(resourceMetadataUrl, error.errorCode, error.message),
        },
      });
    }

    if (error instanceof InvalidTokenError) {
      return new Response(null, {
        status: 401,
        headers: {
          "WWW-Authenticate": bearerChallenge(resourceMetadataUrl, error.errorCode, error.message),
        },
      });
    }

    if (error instanceof JWKSKeyNotFoundError) {
      // A forged token, or a valid token whose signing key rotated out of the
      // JWKS: the resource server cannot validate it. RFC 6750 invalid_token
      // so the client re-runs authorization rather than seeing a server error.
      return new Response(null, {
        status: 401,
        headers: {
          "WWW-Authenticate": bearerChallenge(resourceMetadataUrl, "invalid_token", "Unable to verify token signing key"),
        },
      });
    }

    if (error instanceof JWKSError || error instanceof HTTPError || error instanceof OAuthError) {
      // JWKS fetch, discovery, or metadata failed: verification could not
      // complete for a server-side reason (unreachable zone, non-2xx JWKS,
      // malformed AS metadata). Signal a retryable 503 with a small body,
      // no internals, and no WWW-Authenticate challenge — this is not an
      // auth failure, so the client should not re-run authorization.
      //
      // The HTTPError/OAuthError bases here are the discovery/metadata
      // failures thrown raw by the keyring's discovery path. Token-level
      // subclasses (BadRequest/Unauthorized, InvalidToken/InsufficientScope)
      // are matched in the branches above, so any new client-facing
      // OAuthError/HTTPError must be handled before this branch or it will
      // be mis-bucketed as 503.
      return new Response(JSON.stringify({ error: "temporarily_unavailable" }), {
        status: 503,
        headers: { "Content-Type": "application/json" },
      });
    }

    // Genuinely unexpected error. Rethrow so it surfaces through the
    // Worker's own error handling instead of masquerading as an auth
    // failure. All expected verification failures are mapped above.
    throw error;
  }
}

/**
 * Type guard: returns true if the result is an error Response (not AuthInfo).
 */
export function isAuthError(result: AuthInfo | Response): result is Response {
  return result instanceof Response;
}
