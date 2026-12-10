import type { Request } from "express";
import type { User } from "@a2a-js/sdk/server";
import type { UserBuilder } from "@a2a-js/sdk/server/express";
import { TokenVerifier } from "@keycardai/oauth/server/tokenVerifier";
import type { TokenVerifierOptions } from "@keycardai/oauth/server/tokenVerifier";
import type { AccessToken } from "@keycardai/oauth/server/accessToken";
import { JWTVerifier } from "@keycardai/oauth/jwt/verifier";
import { JWKSOAuthKeyring } from "@keycardai/oauth/keyring";
import { ConfigurationError } from "@keycardai/oauth/errors";
import type { RequestContext } from "@a2a-js/sdk/server";
import { JsonRpcTransportError } from "@a2a-js/sdk/errors";
import { KEYCARD_ACCESS_TOKEN } from "@keycardai/express";
import { requireAlgorithmSupport } from "./algorithmSupport.js";

/**
 * JSON-RPC error code used when `keycardUserBuilder` rejects a request.
 * A2A 1.0 defines no authentication error of its own
 * (authentication failures are expected at the HTTP layer as 401); this is
 * the JSON-RPC 2.0 reserved server-error code, outside the A2A range
 * `-32001..-32009`.
 */
export const UNAUTHENTICATED_JSONRPC_CODE = -32000;

function unauthenticated(message: string): JsonRpcTransportError {
  return new JsonRpcTransportError({
    jsonrpc: "2.0",
    id: null,
    error: { code: UNAUTHENTICATED_JSONRPC_CODE, message },
  });
}

/**
 * A Keycard-verified user. Implements `@a2a-js/sdk`'s `User` interface
 * and carries the full `AccessToken` for downstream delegation.
 *
 * Python equivalent: the `KeycardUser` injected into `ServerCallContext.state`
 * by `KeycardServerCallContextBuilder`.
 */
export class KeycardUser implements User {
  readonly accessToken: AccessToken;
  readonly userName: string;

  constructor(accessToken: AccessToken) {
    const { issuer, sub, clientId } = accessToken;
    if (typeof issuer !== "string" || !issuer) {
      throw unauthenticated("A2A access token must have an issuer");
    }
    const ownerId = sub || clientId;
    const loneSurrogate = /[\uD800-\uDFFF]/u;
    if (loneSurrogate.test(issuer) || loneSurrogate.test(ownerId)) {
      throw unauthenticated("A2A task owner claims must contain valid Unicode");
    }
    this.accessToken = accessToken;
    this.userName = JSON.stringify([sub ? "sub" : "client_id", issuer, ownerId]);
  }

  get isAuthenticated(): boolean {
    return true;
  }
}

/**
 * Verification options for `keycardUserBuilder`'s standalone mode.
 *
 * Set `audience` to this agent's public URL so tokens minted for other
 * resources are rejected. When `audience` is unset, the audience check
 * is disabled.
 */
export type KeycardUserBuilderOptions = Pick<
  TokenVerifierOptions,
  "issuer" | "audience" | "enableMultiZone" | "keyring" | "requiredScopes"
> & {
  /** Signature algorithms accepted by the standalone verifier. */
  algorithms?: readonly string[];
};

/**
 * Returns a `UserBuilder` for `@a2a-js/sdk`'s Express handlers that injects
 * a `KeycardUser` into the request context.
 *
 * Mount `requireBearerAuth` from `@keycardai/express` (re-exported by this
 * package) in front of the JSON-RPC handler. The middleware verifies the
 * bearer token, responds to auth failures with HTTP 401 and an RFC 6750
 * `WWW-Authenticate` challenge, sets `req.auth` to the verified
 * `AccessToken`, and brands the request with the `KEYCARD_ACCESS_TOKEN`
 * provenance symbol. The builder then wraps that token in a `KeycardUser`
 * without verifying it a second time. Only the symbol is trusted, never
 * bare `req.auth`: other middleware (notably express-jwt, whose default
 * `requestProperty` is also "auth"; see the express-jwt#311 note in
 * `@keycardai/express`) populates the same property, and a token verified
 * under foreign rules must not become an authenticated `KeycardUser` or
 * flow into RFC 8693 delegation as a subject token.
 *
 * ```ts
 * app.post(
 *   "/a2a/jsonrpc",
 *   requireBearerAuth({ zoneUrl: "https://zone.keycard.cloud" }),
 *   jsonRpcHandler({ requestHandler, userBuilder: keycardUserBuilder() }),
 * );
 * ```
 *
 * When the brand is absent, the builder falls back to verifying the bearer
 * token itself using `options` (which are then required). In that standalone
 * mode auth failures throw a JSON-RPC `-32000` error, which `@a2a-js/sdk`'s
 * handlers return as a JSON-RPC error body over HTTP 200 with no
 * `WWW-Authenticate` challenge. Prefer the `requireBearerAuth` composition.
 *
 * When `options.algorithms` lists an ML-DSA algorithm the runtime's WebCrypto
 * cannot verify, every request gets the same HTTP 503
 * `{"error":"temporarily_unavailable"}` with no `WWW-Authenticate`, before
 * credentials are read, and the builder throws a `ConfigurationError`. The
 * runtime is probed once per process and the configuration error is logged
 * once.
 *
 * Python equivalent: `KeycardServerCallContextBuilder`, the auth extension
 * point of `a2a-sdk` where Keycard auth is wired in.
 */
export function keycardUserBuilder(options?: KeycardUserBuilderOptions): UserBuilder {
  if (options?.algorithms !== undefined) {
    new JWTVerifier(options.keyring ?? new JWKSOAuthKeyring(), {
      issuers: options.issuer,
      algorithms: options.algorithms,
    });
  }
  const verifier = options
    ? new TokenVerifier({
        issuer: options.issuer,
        audience: options.audience,
        enableMultiZone: options.enableMultiZone,
        keyring: options.keyring,
        requiredScopes: options.requiredScopes,
        allowedAlgorithms: options.algorithms,
      })
    : undefined;
  const checkAlgorithms = requireAlgorithmSupport(options?.algorithms);

  return async (req: Request): Promise<User> => {
    if (checkAlgorithms && !(await checkAlgorithms())) {
      if (req.res && !req.res.headersSent) req.res.status(503).json({ error: "temporarily_unavailable" });
      throw new ConfigurationError("Bearer verification is unavailable: WebCrypto ML-DSA support is required.");
    }

    // Token already verified by requireBearerAuth middleware: reuse it.
    // Trust only the KEYCARD_ACCESS_TOKEN provenance brand, never bare
    // req.auth, which other middleware (e.g. express-jwt) also populates.
    const preVerified = (req as unknown as Record<symbol, unknown>)[KEYCARD_ACCESS_TOKEN] as
      | AccessToken
      | undefined;
    if (preVerified) {
      return new KeycardUser(preVerified);
    }

    if (!verifier) {
      throw unauthenticated(
        "Request not authenticated: mount requireBearerAuth() in front of this handler, or pass verification options to keycardUserBuilder()",
      );
    }

    const authorization = req.headers.authorization;
    if (!authorization?.startsWith("Bearer ")) {
      throw unauthenticated("Missing or invalid Authorization header");
    }
    const token = authorization.slice(7);
    const accessToken = await verifier.verifyToken(token);
    if (!accessToken) {
      throw unauthenticated("Invalid or expired token");
    }
    return new KeycardUser(accessToken);
  };
}

/**
 * Extract the `AccessToken` from an A2A `RequestContext`.
 * Returns `null` if the request was not authenticated with a Keycard token.
 *
 * ```ts
 * const auth = getKeycardAuth(requestContext);
 * if (!auth) throw new Error("unauthenticated");
 * // use auth.token for downstream delegation
 * ```
 */
export function getKeycardAuth(requestContext: RequestContext): AccessToken | null {
  const user = requestContext.context?.user;
  if (user instanceof KeycardUser) {
    return user.accessToken;
  }
  return null;
}
