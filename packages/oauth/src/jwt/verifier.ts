import { OAuthKeyring } from "../keyring.js";
import { ConfigurationError, InvalidTokenError } from "../errors.js";
import base64url from "../base64url.js";
import {
  DEFAULT_JWT_ALGORITHMS,
  EC_IMPORT_PARAMS,
  RSA_IMPORT_PARAMS,
  SUPPORTED_JWT_ALGORITHMS,
  isJwtAlgorithm,
  keyMatchesAlgorithm,
  mlDsaUnsupported,
  supportsMlDsa,
} from "./algorithms.js";
import type { JWTClaims } from "./signer.js";

export interface JWTVerifierOptions {
  /**
   * Issuer(s) this verifier will accept. The `iss` claim in a presented token
   * must exactly match (string equality) one of these values. Tokens with any
   * other issuer are rejected before any key lookup or network I/O runs.
   */
  issuers: string | readonly string[];

  /**
   * Audience(s) the token must be intended for. When configured, the token's
   * `aud` claim must be present and contain at least one of these values.
   * When omitted, audience is not validated.
   */
  audiences?: string | readonly string[];

  /**
   * Allowed JWT algorithms. Defaults to `["RS256"]`. The `alg` header of a
   * presented token must be a member. `"none"` is always rejected. Values
   * must be RS256, ES256, ML-DSA-44, ML-DSA-65, or ML-DSA-87. Verifying an
   * allowed ML-DSA token requires native WebCrypto ML-DSA support.
   */
  algorithms?: readonly string[];
}

export class JWTVerifier {
  #keyring: OAuthKeyring;
  #issuers: ReadonlySet<string>;
  #audiences?: ReadonlySet<string>;
  #algorithms: ReadonlySet<string>;

  constructor(keyring: OAuthKeyring, options: JWTVerifierOptions) {
    const rawIssuers =
      typeof options?.issuers === "string" ? [options.issuers] : options?.issuers ?? [];
    if (rawIssuers.length === 0) {
      throw new ConfigurationError("JWTVerifier requires at least one trusted issuer");
    }

    const rawAudiences =
      typeof options.audiences === "string"
        ? [options.audiences]
        : options.audiences ?? [];

    const rawAlgorithms = options.algorithms ?? DEFAULT_JWT_ALGORITHMS;
    for (const alg of rawAlgorithms) {
      if (!isJwtAlgorithm(alg)) {
        throw new ConfigurationError(
          `JWTVerifier does not implement signature verification for "${alg}". ` +
            `Supported: ${SUPPORTED_JWT_ALGORITHMS.join(", ")}.`,
        );
      }
    }

    this.#keyring = keyring;
    this.#issuers = new Set(rawIssuers);
    // An empty `audiences` list means "unconfigured" — matches the ergonomic
    // intent of passing `audiences: []`. A non-empty list switches audience
    // validation on; a missing `aud` fails closed.
    this.#audiences = rawAudiences.length > 0 ? new Set(rawAudiences) : undefined;
    this.#algorithms = new Set(rawAlgorithms);
  }

  async verify(token: string): Promise<JWTClaims> {
    const parts = token.split(".");
    if (parts.length !== 3) {
      throw new InvalidTokenError("Malformed JWT");
    }
    const [header, payload, signature] = parts;

    let jsonHeader: { alg?: string; kid?: string };
    let jsonPayload: JWTClaims;
    try {
      jsonHeader = JSON.parse(autob(header));
      jsonPayload = JSON.parse(autob(payload));
    } catch {
      throw new InvalidTokenError("Malformed JWT");
    }

    // Algorithm allowlist. Reject "none" and anything outside the allowlist
    // before any other work.
    const alg = jsonHeader.alg;
    if (!isJwtAlgorithm(alg) || !this.#algorithms.has(alg)) {
      throw new InvalidTokenError(`Unsupported JWT algorithm: ${alg ?? "none"}`);
    }

    // Issuer allowlist. Rejected BEFORE any keyring call — guarantees a token
    // with an attacker-controlled `iss` can't trigger discovery against an
    // untrusted URL.
    if (!jsonPayload.iss) {
      throw new InvalidTokenError("JWT missing issuer (iss) claim");
    }
    if (!this.#issuers.has(jsonPayload.iss)) {
      throw new InvalidTokenError("Untrusted issuer");
    }

    // Required claims per RFC 9068 § 2.2: iss (above), sub, aud, exp, iat,
    // client_id. Reject NaN / Infinity on the numeric claims explicitly —
    // `typeof NaN === "number"` passes the type check but would make every
    // comparison below false (and with `exp: NaN` that means effectively no
    // expiration).
    if (!Number.isFinite(jsonPayload.exp)) {
      throw new InvalidTokenError("JWT missing expiration (exp) claim");
    }
    if (!Number.isFinite(jsonPayload.iat)) {
      throw new InvalidTokenError("JWT missing issued-at (iat) claim");
    }
    if (!jsonPayload.sub) {
      throw new InvalidTokenError("JWT missing subject (sub) claim");
    }
    if (!jsonPayload.client_id) {
      throw new InvalidTokenError("JWT missing client_id claim");
    }
    if (jsonPayload.aud === undefined) {
      throw new InvalidTokenError("JWT missing audience (aud) claim");
    }

    // Time-based claims.
    const now = Math.floor(Date.now() / 1000);
    if (now > (jsonPayload.exp as number)) {
      throw new InvalidTokenError("Token expired");
    }
    if (jsonPayload.nbf !== undefined) {
      if (!Number.isFinite(jsonPayload.nbf)) {
        throw new InvalidTokenError("JWT has invalid not-before (nbf) claim");
      }
      if (now < (jsonPayload.nbf as number)) {
        throw new InvalidTokenError("Token not yet valid");
      }
    }

    // Audience match against the configured allowlist. Presence of `aud` is
    // already required above; an audience-scoped verifier additionally requires
    // it to contain one of the configured audiences (RFC 8707 resource
    // indicators).
    if (this.#audiences) {
      const aud = jsonPayload.aud!;
      const audValues = Array.isArray(aud) ? aud : [aud];
      const matched = audValues.some((a) => this.#audiences!.has(a));
      if (!matched) {
        throw new InvalidTokenError("Audience mismatch");
      }
    }

    // Only after all cheap policy checks do we touch the keyring.
    if (!jsonHeader.kid) {
      throw new InvalidTokenError("JWT missing key id (kid) header");
    }
    const mlDsa = alg !== "RS256" && alg !== "ES256";
    if (mlDsa && !(await supportsMlDsa(alg))) throw mlDsaUnsupported(alg);
    const key = await this.#keyring.key(jsonPayload.iss, jsonHeader.kid, alg);
    if (!keyMatchesAlgorithm(key, alg)) {
      throw new InvalidTokenError("JWT algorithm does not match the verification key");
    }

    const params = alg === "RS256" ? RSA_IMPORT_PARAMS.name
      : alg === "ES256" ? { name: EC_IMPORT_PARAMS.name, hash: "SHA-256" }
      : { name: alg, context: new Uint8Array(0) };
    let verified: boolean;
    try {
      verified = await crypto.subtle.verify(
        params,
        key,
        base64url.decode(signature),
        new TextEncoder().encode(`${header}.${payload}`),
      );
    } catch (error) {
      if (!(error instanceof DOMException)) throw error;
      if (mlDsa && error.name === "NotSupportedError") throw mlDsaUnsupported(alg);
      if (error.name !== "OperationError" && error.name !== "InvalidAccessError") throw error;
      throw new InvalidTokenError("Invalid signature");
    }
    if (!verified) {
      throw new InvalidTokenError("Invalid signature");
    }

    return jsonPayload;
  }
}

function autob(data: string): string {
  return atob(data.replace(/-/g, "+").replace(/_/g, "/"));
}
