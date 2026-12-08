import { basicAuthorization, createClientAuthentication } from "@keycardai/oauth/credentials";
import type { ApplicationCredential, ClientAuthentication } from "@keycardai/oauth/credentials";
import { ConfigurationError } from "@keycardai/oauth/errors";
import type { PrivateKeyring, IdentifiableKey } from "@keycardai/oauth/keyring";
import { JWTSigner } from "@keycardai/oauth/jwt/signer";
import type { TokenExchangeRequest } from "@keycardai/oauth/tokenExchange";

import { omitWhenPrinted } from "./printed.js";

export type { ApplicationCredential, ClientAuthentication } from "@keycardai/oauth/credentials";

const JWT_BEARER_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** Fields a prepared `TokenExchangeRequest` leaves out of its `util.inspect` form. */
const TOKEN_EXCHANGE_SECRETS = ["subjectToken", "actorToken", "clientAssertion"] as const;

// =============================================================================
// WorkersClientSecret — Basic auth credential for Workers
// =============================================================================

export class WorkersClientSecret implements ApplicationCredential {
  #clientId: string;
  #clientSecret: string;

  constructor(clientId: string, clientSecret: string) {
    this.#clientId = clientId;
    this.#clientSecret = clientSecret;
  }

  /** Returns a value that `util.inspect` and `console.log` print without `clientSecret`. */
  getAuth(): { clientId: string; clientSecret: string } {
    return omitWhenPrinted({ clientId: this.#clientId, clientSecret: this.#clientSecret }, "ClientAuth", ["clientSecret"]);
  }

  /**
   * Returns an HTTP Basic `Authorization` header. `form` is empty. The
   * credential is single-zone, so `issuer` does not select anything.
   */
  async clientAuthentication(_issuer: string, _endpoint: string): Promise<ClientAuthentication> {
    return createClientAuthentication(
      { Authorization: basicAuthorization(this.#clientId, this.#clientSecret) },
      {},
    );
  }

  async prepareTokenExchangeRequest(
    subjectToken: string,
    resource: string,
  ): Promise<TokenExchangeRequest> {
    return omitWhenPrinted<TokenExchangeRequest>({
      subjectToken,
      resource,
      subjectTokenType: "urn:ietf:params:oauth:token-type:access_token",
    }, "TokenExchangeRequest", TOKEN_EXCHANGE_SECRETS);
  }
}

// =============================================================================
// WorkersWebIdentity — private_key_jwt credential for Workers (RFC 7523)
// =============================================================================

export interface WorkersWebIdentityOptions {
  /** The `kid` of the key in the public JWKS. Defaults to `"worker-key"`. */
  keyId?: string;
  /**
   * The registered OAuth client identifier (the Keycard application-credential
   * `identifier`), signed as the `iss` and `sub` of the client assertion.
   * Required for `clientAuthentication`. An empty string counts as not set.
   */
  clientId?: string;
}

export class WorkersWebIdentity implements ApplicationCredential {
  #privateKeyPem: string;
  #keyId: string;
  #clientId?: string;
  #cryptoKey?: CryptoKey;
  #publicJwk?: Record<string, unknown>;
  #importPromise?: Promise<void>;

  constructor(privateKeyPem: string, keyId?: string);
  constructor(privateKeyPem: string, options?: WorkersWebIdentityOptions);
  constructor(privateKeyPem: string, keyIdOrOptions?: string | WorkersWebIdentityOptions) {
    const options =
      typeof keyIdOrOptions === "string" ? { keyId: keyIdOrOptions } : (keyIdOrOptions ?? {});
    this.#privateKeyPem = privateKeyPem;
    this.#keyId = options.keyId ?? "worker-key";
    this.#clientId = options.clientId || undefined;
  }

  getAuth(): null {
    return null;
  }

  async prepareTokenExchangeRequest(
    subjectToken: string,
    resource: string,
    options?: { tokenEndpoint?: string; authInfo?: Record<string, string> },
  ): Promise<TokenExchangeRequest> {
    await this.#ensureImported();
    const issuer = options?.authInfo?.resource_client_id ?? this.#clientId ?? this.#keyId;
    const audience = options?.tokenEndpoint;
    if (!audience) {
      throw new ConfigurationError("WorkersWebIdentity: token endpoint is required for the assertion audience (aud)");
    }

    return omitWhenPrinted<TokenExchangeRequest>({
      subjectToken,
      resource,
      subjectTokenType: "urn:ietf:params:oauth:token-type:access_token",
      clientAssertionType: JWT_BEARER_ASSERTION_TYPE,
      clientAssertion: await this.#signAssertion(issuer, audience),
    }, "TokenExchangeRequest", TOKEN_EXCHANGE_SECRETS);
  }

  /**
   * Returns a newly signed `client_assertion` and its `client_assertion_type`.
   * `headers` is empty. The assertion's `iss` and `sub` are `clientId`, its
   * `aud` is `endpoint`, and its `jti` is new on every call. Throws
   * `ConfigurationError` when `clientId` is not set.
   */
  async clientAuthentication(_issuer: string, endpoint: string): Promise<ClientAuthentication> {
    const clientId = this.#requireClientId();
    if (!endpoint) {
      throw new ConfigurationError("WorkersWebIdentity: endpoint is required for the assertion audience (aud)");
    }
    await this.#ensureImported();
    return createClientAuthentication({}, {
      client_assertion_type: JWT_BEARER_ASSERTION_TYPE,
      client_assertion: await this.#signAssertion(clientId, endpoint),
    });
  }

  /** Throws `ConfigurationError` when `clientId` is not set. */
  checkClientAuthentication(): void {
    this.#requireClientId();
  }

  #requireClientId(): string {
    if (!this.#clientId) {
      throw new ConfigurationError(
        "WorkersWebIdentity: clientId is required for client authentication (the assertion iss and sub)",
      );
    }
    return this.#clientId;
  }

  /** Signs an RFC 7523 client assertion that expires 300 seconds after issue. */
  #signAssertion(issuer: string, audience: string): Promise<string> {
    const keyring = new WorkersPrivateKeyring(this.#cryptoKey!, this.#keyId, issuer);
    const signer = new JWTSigner(keyring);

    const now = Math.floor(Date.now() / 1000);
    return signer.sign({
      iss: issuer,
      sub: issuer,
      aud: audience,
      jti: crypto.randomUUID(),
      iat: now,
      exp: now + 300,
    });
  }

  /**
   * Returns the public JWKS for serving at /.well-known/jwks.json.
   * Must call after at least one prepareTokenExchangeRequest or importKey.
   */
  async getPublicJwks(): Promise<{ keys: Record<string, unknown>[] }> {
    await this.#ensureImported();
    return { keys: [this.#publicJwk!] };
  }

  async #ensureImported(): Promise<void> {
    if (this.#cryptoKey) return;
    if (!this.#importPromise) {
      this.#importPromise = this.#importKey();
    }
    return this.#importPromise;
  }

  async #importKey(): Promise<void> {
    // WebCrypto only imports PKCS#8 ("BEGIN PRIVATE KEY"). A PKCS#1 key
    // ("BEGIN RSA PRIVATE KEY", the OpenSSL 1.x `openssl genrsa` default)
    // would fail deep inside crypto.subtle.importKey with an opaque
    // DataError, so detect it up front and explain how to convert.
    if (this.#privateKeyPem.includes("-----BEGIN RSA PRIVATE KEY-----")) {
      throw new Error(
        'Private key is in PKCS#1 format ("BEGIN RSA PRIVATE KEY"), which WebCrypto cannot import. ' +
          "Convert it to unencrypted PKCS#8: " +
          "openssl pkcs8 -topk8 -nocrypt -in private-key.pem -out private-key-pkcs8.pem " +
          "(openssl prompts for the passphrase if the key is encrypted)",
      );
    }
    if (this.#privateKeyPem.includes("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
      throw new Error(
        'Private key is encrypted PKCS#8 ("BEGIN ENCRYPTED PRIVATE KEY"), which WebCrypto cannot import. ' +
          "Decrypt it to unencrypted PKCS#8: " +
          "openssl pkcs8 -topk8 -nocrypt -in private-key.pem -out private-key-pkcs8.pem",
      );
    }

    // Strip PEM headers and decode
    const pemBody = this.#privateKeyPem
      .replace(/-----BEGIN PRIVATE KEY-----/g, "")
      .replace(/-----END PRIVATE KEY-----/g, "")
      .replace(/\s/g, "");

    const binaryDer = Uint8Array.from(atob(pemBody), (c) => c.charCodeAt(0));

    // Import as private key for signing
    this.#cryptoKey = await crypto.subtle.importKey(
      "pkcs8",
      binaryDer.buffer,
      { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-256" } },
      true, // extractable — needed to export public JWK
      ["sign"],
    );

    // Export public key as JWK
    const jwk = await crypto.subtle.exportKey("jwk", this.#cryptoKey);
    this.#publicJwk = {
      kty: jwk.kty,
      n: jwk.n,
      e: jwk.e,
      kid: this.#keyId,
      alg: "RS256",
      use: "sig",
    };
  }
}

// =============================================================================
// WorkersPrivateKeyring — adapts a CryptoKey for JWTSigner
// =============================================================================

class WorkersPrivateKeyring implements PrivateKeyring {
  #key: CryptoKey;
  #kid: string;
  #issuer: string;

  constructor(key: CryptoKey, kid: string, issuer: string) {
    this.#key = key;
    this.#kid = kid;
    this.#issuer = issuer;
  }

  async key(_usage: string): Promise<IdentifiableKey> {
    return {
      key: this.#key,
      kid: this.#kid,
      issuer: this.#issuer,
    };
  }
}
