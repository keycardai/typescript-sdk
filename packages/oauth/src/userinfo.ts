import { requestSignal } from "./requestSignal.js";
import { fetchAuthorizationServerMetadata, type OAuthAuthorizationServerMetadata } from "./discovery.js";
import { ConfigurationError, HTTPError, InsufficientScopeError, InvalidTokenError, OAuthError } from "./errors.js";
import { assertAuthorizationServerUrl } from "./origin.js";
import { discardResponseBody, readResponseText } from "./responseBody.js";

/**
 * Claims returned by the UserInfo endpoint (OIDC Core 1.0 §5.3).
 *
 * Claims are returned exactly as the provider sent them: nothing is filtered
 * to a known set. `sub` is the only claim OIDC requires and is validated
 * present.
 */
export interface UserInfoResponse {
  sub: string;
  /** The full claims document as returned, `sub` included. */
  claims: Record<string, unknown>;
}

export interface FetchUserInfoOptions {
  /** Pre-discovered metadata. When set, no discovery request is made. */
  metadata?: OAuthAuthorizationServerMetadata;
  signal?: AbortSignal;
  /** Timeout in milliseconds for each request to the authorization server (default 10 seconds; 0 disables). */
  timeoutMs?: number;
}

/** Extract the RFC 6750 §3 `error` code from a `WWW-Authenticate` challenge. */
function challengeError(wwwAuthenticate: string | null): string {
  if (!wwwAuthenticate) return "invalid_token";
  const match = /error\s*=\s*"?([^",\s]+)"?/.exec(wwwAuthenticate);
  return match ? match[1] : "invalid_token";
}

/**
 * Fetch the signed-in user's identity claims from the issuer's UserInfo
 * endpoint (OIDC Core 1.0 §5.3).
 *
 * Keycard zone access tokens are authorization-only: identity claims such as
 * `email` or `groups` are not in the token and live behind the issuer's
 * `userinfo_endpoint`. The endpoint is resolved by discovery unless
 * `options.metadata` is supplied, in which case the caller owns caching and
 * refreshing that metadata.
 *
 * The access token is presented as a Bearer credential; the request carries no
 * client authentication, because UserInfo authenticates the user, not the
 * client. Signed (`application/jwt`) responses are not supported. Nothing is
 * cached: caching claims per token is the caller's concern.
 */
export async function fetchUserInfo(
  issuer: string,
  accessToken: string,
  options: FetchUserInfoOptions = {},
): Promise<UserInfoResponse> {
  if (options.metadata) {
    assertAuthorizationServerUrl(issuer, "fetchUserInfo: issuer");
    assertAuthorizationServerUrl(options.metadata.issuer, "Authorization server metadata issuer");
  }
  const metadata = options.metadata
    ?? await fetchAuthorizationServerMetadata(issuer, {
      signal: options.signal,
      timeoutMs: options.timeoutMs,
    });

  if (!metadata.userinfo_endpoint) {
    throw new ConfigurationError(
      `Authorization server "${issuer}" does not advertise a userinfo_endpoint`,
    );
  }
  assertAuthorizationServerUrl(metadata.userinfo_endpoint, "userinfo_endpoint");

  const response = await fetch(metadata.userinfo_endpoint, {
    method: "GET",
    redirect: "manual",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${accessToken}`,
    },
    signal: requestSignal(options.signal, options.timeoutMs),
  });

  if (response.status === 401) {
    discardResponseBody(response);
    const errorCode = challengeError(response.headers.get("www-authenticate"));
    const message =
      `UserInfo request rejected with "${errorCode}": the access token is expired, ` +
      "revoked, or not accepted at the UserInfo endpoint";
    if (errorCode === "insufficient_scope") {
      throw new InsufficientScopeError(message, undefined, { status: response.status, retryable: false });
    }
    if (errorCode === "invalid_token") {
      throw new InvalidTokenError(message, undefined, { status: response.status, retryable: false });
    }
    throw new OAuthError(errorCode, message, undefined, { status: response.status, retryable: false });
  }

  if (!response.ok) {
    discardResponseBody(response);
    throw new HTTPError(
      `UserInfo request to "${metadata.userinfo_endpoint}" failed (HTTP ${response.status})`,
      response.status,
    );
  }

  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.toLowerCase().includes("application/jwt")) {
    discardResponseBody(response);
    throw new OAuthError(
      "invalid_response",
      `Unsupported UserInfo response content type "${contentType}": signed and ` +
      "encrypted UserInfo responses are not supported",
    );
  }

  const text = await readResponseText(response);
  let json: unknown;
  try {
    json = JSON.parse(text) as unknown;
  } catch {
    throw new OAuthError("invalid_response", "Malformed JSON in UserInfo response");
  }
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    throw new OAuthError(
      "invalid_response",
      "UserInfo response must be a JSON object of claims",
    );
  }

  const claims = json as Record<string, unknown>;
  const sub = claims.sub;
  if (typeof sub !== "string" || sub.length === 0) {
    throw new OAuthError(
      "invalid_response",
      "UserInfo response must include a 'sub' claim",
    );
  }

  return { sub, claims };
}
