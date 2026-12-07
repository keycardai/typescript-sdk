import { JWTVerifier } from "../jwt/verifier.js";
import { DEFAULT_JWT_ALGORITHMS } from "../jwt/algorithms.js";
import { ConfigurationError, InvalidTokenError, JWKSKeyNotFoundError } from "../errors.js";
import { JWKSOAuthKeyring, type OAuthKeyring } from "../keyring.js";
import type { JWTClaims } from "../jwt/signer.js";
import { omitWhenPrinted } from "../printed.js";
import type { AccessToken } from "./accessToken.js";

type Audience = string | readonly string[] | Record<string, string>;

function isAudienceList(audience: Audience | undefined): audience is readonly string[] {
  return Array.isArray(audience);
}

export interface TokenVerifierOptions {
  /**
   * Issuer URL for the Keycard zone, e.g. "https://zone-id.keycard.cloud" for
   * single-zone deployments. With `enableMultiZone: true`, this is the base
   * URL whose host gets prefixed with the per-request zoneId.
   */
  issuer: string;
  /**
   * Required scopes. When set, every value must be present in the token's
   * `scope` claim or verification returns null.
   */
  requiredScopes?: readonly string[];
  /**
   * Allowed signing algorithms. Defaults to ["RS256"]. ES256 and ML-DSA are
   * opt-in; ML-DSA verification requires native WebCrypto support.
   */
  allowedAlgorithms?: readonly string[];
  /**
   * When true, callers can supply a per-request zoneId via verifyTokenForZone.
   * Each zone gets its own issuer URL and audience.
   */
  enableMultiZone?: boolean;
  /**
   * Audience to validate against. A string or nonempty list applies to every
   * zone. A token must contain at least one accepted audience.
   * A `Record<zoneId, audience>` selects the audience per zone; if a request
   * arrives for a zoneId with no entry in the dict, verification fails closed
   * (returns null) rather than silently dropping audience validation.
   *
   * When omitted the verifier accepts a token minted for any resource in the
   * zone and warns once at construction.
   */
  audience?: Audience;
  /**
   * Custom keyring (e.g. for testing or shared caches). When omitted,
   * a fresh JWKSOAuthKeyring is constructed.
   */
  keyring?: OAuthKeyring;
}

export class TokenVerifier {
  #issuer: string;
  #requiredScopes: readonly string[];
  #allowedAlgorithms: readonly string[];
  #enableMultiZone: boolean;
  #audience?: Audience;
  #keyring: OAuthKeyring;

  constructor(options: TokenVerifierOptions) {
    if (!options.issuer) {
      throw new Error("TokenVerifier: issuer is required");
    }
    if (isAudienceList(options.audience) && options.audience.length === 0) {
      throw new ConfigurationError("TokenVerifier: audience must not be an empty list");
    }
    this.#issuer = options.issuer;
    this.#requiredScopes = options.requiredScopes ?? [];
    this.#allowedAlgorithms = options.allowedAlgorithms ?? DEFAULT_JWT_ALGORITHMS;
    this.#enableMultiZone = options.enableMultiZone ?? false;
    this.#audience = options.audience;
    this.#keyring = options.keyring ?? new JWKSOAuthKeyring();
    if (options.audience === undefined) {
      console.warn(
        "TokenVerifier: no audience configured, so this verifier accepts a token " +
          "minted for any resource in the zone; set audience to this server's registered " +
          "resource identifier.",
      );
    }
  }

  /**
   * Verifies a bearer token against the configured issuer.
   *
   * Resolves to null when the token is invalid: malformed, expired, wrong
   * issuer or audience, bad signature, missing a required scope, or signed
   * with a kid that is absent from a JWKS that loaded ({@link JWKSKeyNotFoundError}).
   *
   * Throws when verification could not complete because the zone's signing
   * keys or authorization-server metadata could not be fetched
   * ({@link JWKSError} other than key-not-found). Middleware maps that to a 503 so the
   * client keeps its token and retries instead of signing in again.
   */
  async verifyToken(token: string): Promise<AccessToken | null> {
    return this.#verify(token, undefined);
  }

  /**
   * Verifies a token against the issuer of one zone. The zone id must be a
   * DNS label (see {@link isDnsLabel}); any other value fails verification
   * before an issuer is built or the keyring is consulted.
   *
   * Resolves to null for an invalid token and throws when the zone's keys or
   * metadata could not be fetched, exactly as {@link verifyToken}.
   */
  async verifyTokenForZone(token: string, zoneId: string): Promise<AccessToken | null> {
    if (!isDnsLabel(zoneId)) {
      return null;
    }
    return this.#verify(token, zoneId);
  }

  /** Whether the verifier can trust more than its configured base issuer. */
  get isMultiZone(): boolean {
    return this.#enableMultiZone;
  }

  /**
   * Flushes JWKS keys and discovery results from the underlying keyring.
   * Use after a global key rotation. No-op if the injected keyring does
   * not expose a `clear()` method.
   */
  clearCache(): void {
    const keyring = this.#keyring as { clear?: () => void };
    keyring.clear?.();
  }

  async #verify(token: string, zoneId: string | undefined): Promise<AccessToken | null> {
    let audience: string | readonly string[] | undefined;
    if (typeof this.#audience === "string" || isAudienceList(this.#audience)) {
      audience = this.#audience;
    } else if (this.#audience !== undefined) {
      if (!zoneId || !Object.prototype.hasOwnProperty.call(this.#audience, zoneId)) {
        return null;
      }
      audience = this.#audience[zoneId];
    }

    const issuer = this.#enableMultiZone && zoneId
      ? buildZoneScopedIssuer(this.#issuer, zoneId)
      : this.#issuer;

    try {
      const verifier = new JWTVerifier(this.#keyring, {
        issuers: [issuer],
        audiences: audience,
        algorithms: this.#allowedAlgorithms,
      });
      const claims = await verifier.verify(token);
      if (!this.#scopesSatisfied(claims)) {
        return null;
      }
      return toAccessToken(token, claims);
    } catch (error) {
      if (error instanceof InvalidTokenError || error instanceof JWKSKeyNotFoundError) {
        return null;
      }
      throw error;
    }
  }

  #scopesSatisfied(claims: JWTClaims): boolean {
    if (this.#requiredScopes.length === 0) {
      return true;
    }
    if (typeof claims.scope !== "string") {
      return false;
    }
    const tokenScopes = new Set(claims.scope.split(" ").filter(Boolean));
    return this.#requiredScopes.every((s) => tokenScopes.has(s));
  }
}

function toAccessToken(token: string, claims: JWTClaims): AccessToken {
  const scopes = typeof claims.scope === "string"
    ? claims.scope.split(" ").filter(Boolean)
    : [];
  const resourceClaim = claims["resource"];
  const resource = typeof resourceClaim === "string" ? resourceClaim : undefined;
  const expiresAt = typeof claims.exp === "number" ? claims.exp : undefined;
  const sub = typeof claims.sub === "string" ? claims.sub : undefined;
  const subProfile = optionalStringClaim(claims, "sub_profile");
  const keycardAppId = optionalStringClaim(claims, "keycard_app_id");
  // JWTVerifier validates client_id is present and a non-empty string before
  // returning, so this assertion is load-bearing only at the type boundary.
  const accessToken: AccessToken = {
    token,
    issuer: claims.iss,
    clientId: claims.client_id as string,
    scopes,
    expiresAt,
    resource,
    sub,
    subProfile,
    keycardAppId,
    aud: typeof claims.aud === "string" ? [claims.aud] : claims.aud ?? [],
    ...(claims.act !== null && typeof claims.act === "object" && !Array.isArray(claims.act)
      ? { act: claims.act as Record<string, unknown> }
      : {}),
  };
  return omitWhenPrinted(accessToken, "AccessToken", ["token"]);
}

function optionalStringClaim(claims: JWTClaims, name: string): string | undefined {
  const value = claims[name];
  return typeof value === "string" ? value : undefined;
}

/**
 * A DNS label: 1 to 63 letters, digits, and hyphens, not starting or ending
 * with a hyphen. Every Keycard zone id (26 lowercase alphanumerics) is one.
 */
function isDnsLabel(value: string): boolean {
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(value);
}

function buildZoneScopedIssuer(baseIssuer: string, zoneId: string): string {
  const url = new URL(baseIssuer);
  return `${url.protocol}//${zoneId}.${url.host}`;
}
