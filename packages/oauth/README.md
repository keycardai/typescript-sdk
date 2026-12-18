# @keycardai/oauth

OAuth 2.0 primitives for Keycard: JWKS key management, JWT signing and verification, authorization server discovery, RFC 8693 token exchange (including impersonation), and server-tier primitives (`AccessContext`, `TokenVerifier`, `ClientSecret`) with multi-zone support. **Zero MCP dependencies.**

This is the foundational layer of the [Keycard TypeScript SDK](../../README.md). If you're building an MCP server, you probably want [`@keycardai/mcp`](../mcp/) instead, which includes this package as a dependency.

## Installation

```bash
npm install @keycardai/oauth
```

## Quick Start

### Sign and Verify JWTs

```typescript
import { JWTSigner } from "@keycardai/oauth/jwt/signer";
import { JWTVerifier } from "@keycardai/oauth/jwt/verifier";
import { JWKSOAuthKeyring } from "@keycardai/oauth/keyring";

// Sign a JWT
const keyring = new JWKSOAuthKeyring();
const signer = new JWTSigner(keyring);
const token = await signer.sign({
  sub: "user-123",
  aud: "https://api.example.com",
  scope: "read write",
});

// Verify a JWT. `issuers` is required — it binds the verifier to the
// authorization server(s) you trust. Tokens with any other `iss` are
// rejected before the keyring is consulted.
const verifier = new JWTVerifier(keyring, {
  issuers: "https://your-zone.keycard.cloud",
  // audiences: "https://api.example.com", // optional
});
const claims = await verifier.verify(token);
```

Verification defaults to `RS256`. Opt in to `ES256`, `ML-DSA-44`, `ML-DSA-65`, or
`ML-DSA-87` with the verifier's `algorithms` option. ML-DSA requires a runtime with
native ML-DSA WebCrypto support (for example, Node.js 24.7 or later in the 24.x
line). When the runtime does not support it, verifying an allowed ML-DSA token
throws `ConfigurationError` before key lookup. Other algorithms and the Node.js
runtime minimum are unaffected. Signing remains RS256 only.

An ML-DSA-65 bearer token is typically about 5 KB. Check per-header and total
header limits in your proxies and application framework before enabling issuance.

### Discover Authorization Server Metadata

```typescript
import { fetchAuthorizationServerMetadata } from "@keycardai/oauth/discovery";

const metadata = await fetchAuthorizationServerMetadata(
  "https://your-zone.keycard.cloud",
);
console.log(metadata.token_endpoint);
console.log(metadata.jwks_uri);
```

### Token Exchange (RFC 8693)

```typescript
import { TokenExchangeClient } from "@keycardai/oauth/tokenExchange";

const client = new TokenExchangeClient("https://your-zone.keycard.cloud", {
  clientId: "your-client-id",
  clientSecret: "your-client-secret",
});

const response = await client.exchangeToken({
  subjectToken: userBearerToken,
  resource: "https://api.github.com",
});

console.log(response.accessToken);
```

Both `TokenExchangeClient` and `ClientCredentialsClient` accept an options
object with `issuer`, `metadata`, or both, along with the usual client options.
Supplied metadata skips discovery, must include `token_endpoint`, and must
match any explicit issuer (ignoring a trailing slash). The caller is
responsible for refreshing it.

```typescript
import { ClientCredentialsClient } from "@keycardai/oauth/clientCredentials";
import { fetchAuthorizationServerMetadata } from "@keycardai/oauth/discovery";

const metadata = await fetchAuthorizationServerMetadata("https://your-zone.keycard.cloud");
const exchange = new TokenExchangeClient({ metadata, clientId, clientSecret });
const credentials = new ClientCredentialsClient({ metadata, clientId, clientSecret });
```

### Impersonation (substitute-user token exchange)

```typescript
import { TokenExchangeClient } from "@keycardai/oauth/tokenExchange";

const client = new TokenExchangeClient("https://your-zone.keycard.cloud", {
  clientId: "your-client-id",
  clientSecret: "your-client-secret",
});

const response = await client.impersonate({
  userIdentifier: "user@example.com",
  resource: "https://graph.microsoft.com",
});

console.log(response.accessToken);
```

Impersonation is a privileged operation gated by Keycard policy. The calling
application authenticates via client credentials, and the impersonated user
must have a delegated grant for the target resource.

### Multi-Zone Credentials

```typescript
import { TokenExchangeClient } from "@keycardai/oauth/tokenExchange";
import { ClientSecret } from "@keycardai/oauth/server";

const credential = new ClientSecret({
  "https://zone-a.keycard.cloud": ["client-id-a", "client-secret-a"],
  "https://zone-b.keycard.cloud": ["client-id-b", "client-secret-b"],
});

const client = new TokenExchangeClient("https://zone-a.keycard.cloud", { credential });

const response = await client.exchangeToken(
  { subjectToken: userToken, resource: "https://api.example.com" },
  { issuer: "https://zone-a.keycard.cloud" },
);
```

Keys are zone issuer URLs, and `issuer` selects the entry for the call. An
issuer with no entry gets no client authentication.

### Workload Identity Credentials

```typescript
import { TokenExchangeClient } from "@keycardai/oauth/tokenExchange";
import { WorkloadIdentity, FileTokenSource } from "@keycardai/oauth/server";

const credential = new WorkloadIdentity(new FileTokenSource(), { clientId: "my-client" });
const client = new TokenExchangeClient("https://your-zone.keycard.cloud", { credential });

const response = await client.exchangeToken({
  subjectToken: userToken,
  resource: "https://api.example.com",
});
```

`exchangeToken` fetches the current platform token on every call and sends it
as the `client_assertion`. A request that already sets `clientAssertion` is
sent as is.

### Credential discovery

Use the Node.js factory to construct a credential explicitly. It reads
`process.env` at call time unless you pass an environment mapping.

```typescript
import { discoverCredential } from "@keycardai/oauth";

const credential = discoverCredential({ env: process.env, webIdentityServerName: "payments-api" });
```

Set `KEYCARD_CLIENT_ID` and `KEYCARD_CLIENT_SECRET` for client credentials,
a `FileTokenSource` environment variable for a projected token file, or
`KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR` for web identity. If more than one is
configured, set `KEYCARD_APPLICATION_CREDENTIAL_TYPE` to `client_secret`,
`workload_identity`, or `web_identity`. The deprecated
`eks_workload_identity` selector is an alias for `workload_identity`.
Selecting `web_identity` without a directory uses the WebIdentity default.
Invalid or ambiguous configuration throws `CredentialDiscoveryError`, which
provides a `reason` and the list of `resolvable` credential types.

### Server-tier Token Verification

```typescript
import { TokenVerifier } from "@keycardai/oauth/server";

const verifier = new TokenVerifier({
  issuer: "https://your-zone.keycard.cloud",
  requiredScopes: ["read"],
  audience: "https://api.example.com",
});

const accessToken = await verifier.verifyToken(bearerToken);
if (!accessToken) {
  // 401 Unauthorized
}
console.log(accessToken.clientId, accessToken.scopes);
```

`verifyToken` returns `AccessToken | null`. Verification failures (bad signature,
expired token, missing scope, audience mismatch) return `null`; callers map that
to an HTTP 401. `verifyTokenForZone(token, zoneId)` enables per-zone validation
when the verifier is constructed with `enableMultiZone: true`.
Use `allowedAlgorithms` to opt in to ES256 or ML-DSA, with the same runtime
requirements as `JWTVerifier`.

### Dynamic Client Registration (RFC 7591)

```typescript
import { registerClient } from "@keycardai/oauth/registration";

const response = await registerClient("https://your-zone.keycard.cloud", {
  clientName: "My Service",
  redirectUris: ["https://app.example.com/callback"],
  grantTypes: ["client_credentials"],
  scope: "read write",
});

console.log(response.clientId, response.clientSecret);
```

`registerClient` discovers the AS's `registration_endpoint` from
`.well-known/oauth-authorization-server`, posts the request as JSON, and
returns the issued client credentials. Throws `OAuthError` on RFC 6749 §5.2
error responses, a plain `Error` on missing `registration_endpoint` or
non-OAuth HTTP failures.

### PKCE (RFC 7636)

```typescript
import {
  generateCodeVerifier,
  generateCodeChallenge,
  generatePkcePair,
  exchangeAuthorizationCode,
  authenticate,
} from "@keycardai/oauth/pkce";

// Generate primitives for a custom auth-code flow
const { codeVerifier, codeChallenge } = await generatePkcePair();

// Exchange code received at the redirect URI
const tokens = await exchangeAuthorizationCode(
  "https://your-zone.keycard.cloud",
  authorizationCode,
  { codeVerifier, redirectUri: "https://app.example.com/callback", clientId: "my-client" },
);

// Or let authenticate() drive the full flow (Node.js only)
const tokens2 = await authenticate("https://your-zone.keycard.cloud", {
  clientId: "my-client",
  scopes: ["read", "write"],
});
```

`generateCodeVerifier` and `generateCodeChallenge` use the global `crypto` API and
are runtime-agnostic (Node.js, Cloudflare Workers, browser). `authenticate()` drives
the full browser-launch and loopback-callback flow and **requires Node.js** — it uses
dynamic imports of `node:http` and `node:child_process` and will throw a runtime error
if called in a non-Node environment.

### Web-App Authorization-Code Flow

For servers that own a registered redirect URI and receive the callback on their
own route. The SDK keeps no state between the two calls: store `state` and
`codeVerifier` in the user's session (or a signed cookie) alongside the request.

```typescript
import { beginAuthorization, completeAuthorization } from "@keycardai/oauth/webApp";

// GET /login
const flow = await beginAuthorization("https://your-zone.keycard.cloud", {
  clientId: "my-client",
  redirectUri: "https://app.example.com/callback",
  scopes: ["openid", "email"],
  // one RFC 8707 `resource` parameter per entry
  resources: ["https://api.example.com", "https://files.example.com"],
});
session.set({ state: flow.state, codeVerifier: flow.codeVerifier, resources: flow.resources });
redirect(flow.url);

// GET /callback
const tokens = await completeAuthorization("https://your-zone.keycard.cloud", {
  callbackParams: new URL(request.url).searchParams,
  state: session.get("state"),
  codeVerifier: session.get("codeVerifier"),
  clientId: "my-client",
  redirectUri: "https://app.example.com/callback",
});
```

The authorization server binds the requested resources into the authorization
code at authorize time, so completion sends no `resource` parameter. A callback
carrying `error` throws `AuthorizationDeniedError` and a missing or non-matching
`state` throws `StateMismatchError`, both before any token request.

A confidential client can authenticate the code exchange with a `credential` in
place of `clientId` and `clientSecret`, such as a keyless `WorkloadIdentity`. Pass
its `clientId` to `beginAuthorization`; the code is bound to that client.

```typescript
const credential = new WorkloadIdentity(new FileTokenSource(), { clientId: "my-client" });
const tokens = await completeAuthorization("https://your-zone.keycard.cloud", {
  callbackParams: new URL(request.url).searchParams,
  state: session.get("state"),
  codeVerifier: session.get("codeVerifier"),
  redirectUri: "https://app.example.com/callback",
  credential,
});
```

### Device Authorization Grant (RFC 8628)

For a process with no browser and no redirect URI, such as a headless agent
host. The device asks the zone for a user code, shows it to a person, and polls
until the person approves or denies.

```typescript
import { fetchAuthorizationServerMetadata } from "@keycardai/oauth/discovery";
import { DeviceAuthorizationClient } from "@keycardai/oauth/deviceAuthorization";
import { DevicePollError } from "@keycardai/oauth/errors";
import { WorkloadIdentity, FileTokenSource } from "@keycardai/oauth/server";
import type { TokenResponse } from "@keycardai/oauth/tokenExchange";

const issuer = "https://your-zone.keycard.cloud";
const credential = new WorkloadIdentity(new FileTokenSource(), { clientId: "my-client" });
const metadata = await fetchAuthorizationServerMetadata(issuer);

const client = new DeviceAuthorizationClient(issuer, {
  credential, // or `clientId` for a public client
  metadata,
});
const authorization = await client.requestDeviceAuthorization({
  scopes: ["openid"],
  resources: ["https://api.example.com"],
});
console.log(`Visit ${authorization.verificationUriComplete ?? authorization.verificationUri}`);
console.log(`and confirm the code ${authorization.userCode}`);

let tokens: TokenResponse | undefined;
let interval: number | undefined;
while (!tokens) {
  try {
    tokens = await client.waitForDeviceToken({ authorization, interval });
  } catch (error) {
    if (!(error instanceof DevicePollError)) throw error;
    interval = error.interval;
  }
}
```

The doc comment on `waitForDeviceToken` lists the poll loop rules and when it
throws `DevicePollError`. The loop above resumes it after that error.
`DeviceAuthorization` is a plain value, so you can persist it and poll from
another process that authenticates as the same client. `pollDeviceToken` polls
once. Pass `metadata` so it does not discover on every poll. If you call it in
your own loop, wait longer after a timeout or other network error
(RFC 8628 §3.5).

When the request names more than one resource, the token is not for any one of
them. To get a token for one resource, call `refreshAuthorization` with
`resources` set to it and the same `credential`.

### UserInfo (OIDC Core 1.0 §5.3)

```typescript
import { fetchUserInfo } from "@keycardai/oauth/userinfo";

const user = await fetchUserInfo("https://your-zone.keycard.cloud", accessToken);
user.sub;            // typed subject
user.claims.email;   // full claims document, unfiltered
```

Zone access tokens are authorization-only, so identity claims live behind the
issuer's `userinfo_endpoint`. Pass `{ metadata }` to skip discovery.

### Sending a granted token (Credential Placement)

A token response's `tokenType` says how to send it: `Bearer`, `Basic`,
`Keycard-API-Key` or `Keycard-Password`. For the `Keycard-` types, `method`
says which header, query parameter or cookie gets each value.
`AccessContext.fetch` sends each granted token to the resource it was granted
for, and checks every redirect it follows.

```typescript
import { AccessContext, CredentialPlacementError } from "@keycardai/oauth";

const access = new AccessContext({ "https://api.example.com": response });

try {
  const result = await access.fetch("https://api.example.com/v1/items");
  console.log(result.status);
} catch (error) {
  if (error instanceof CredentialPlacementError) {
    console.error(`not sent: ${error.reason}`);
  }
  throw error;
}
```

`access.httpClient({ allowHeader, allowRedirect, fetch })` sets the options.
To send the fields yourself, `tokenPresentation(response)` returns the
`headers`, `query` and `cookies` to set. Check every redirect hop with
`defaultAllowRedirect`, and do not send the credential to a hop that fails.

### Token Introspection (RFC 7662)

```typescript
import { ClientSecret, introspectToken } from "@keycardai/oauth";

const result = await introspectToken("https://your-zone.keycard.cloud", token, {
  credential: new ClientSecret(clientId, clientSecret),
});

if (result.active) {
  console.log(result.scope);
}
```

Use a confidential client credential. The SDK posts to the advertised
`introspection_endpoint` and does not cache results. Pass pre-discovered
`metadata` to skip discovery. An inactive token returns `{ active: false }`
without throwing.

### Local Agent Token Source (Node.js only)

```typescript
import { AgentTokenSource, isDeclined, resourceTransport } from "@keycardai/oauth/agent";

// No socket: KEYCARD_SOCKET (set by `keycard run`), else the `keycard agent`
// daemon's default socket, which needs org and zone.
const source = new AgentTokenSource({ workload: "nightly-digest", org: "org_1", zone: "zone_1" });

const token = await source.resourceToken("https://api.github.com", { scopes: ["repo"] });

const githubFetch = resourceTransport({ source, resource: "https://api.github.com", scopes: ["repo"] });
const response = await githubFetch("https://api.github.com/user");
```

The local Keycard agent issues the token with the developer's own zone
session, asking them to approve each new request, so the program holds no
credential. Nothing times out the call: the first request waits for the
approval, so pass `signal` to bound it. `isDeclined(error)` and the other
predicates find an `AgentError` on the `cause` chain; a code can have more
than one cause, and the error's `message`, which comes from the agent and
should be neutralized before it reaches a terminal, tells them apart. The
agent caches tokens; every call sends one request to it.

`resourceTransport` attaches the token only to requests to `resource`'s origin,
which must be `https` or loopback `http` (anything else is a
`ConfigurationError` when the transport is built). A request to any other
origin is sent unchanged, without asking the agent. Node's global `fetch` drops
`Authorization` on a cross-origin redirect. A replacement passed as `fetch` may
not, so through it an unset redirect mode (or a Request's default `"follow"`)
is sent as `"manual"`, `init.redirect: "follow"` is a `ConfigurationError`
before the agent is asked, and an explicit `"manual"` or `"error"` is kept.

## API Overview

### JWKS Key Management

| Export | Import Path | Description |
|---|---|---|
| `JWKSOAuthKeyring` | `@keycardai/oauth/keyring` | Fetches and caches JWKS public keys from an authorization server |
| `OAuthKeyring` (type) | `@keycardai/oauth/keyring` | Interface for public key lookup by issuer, key ID, and optional algorithm (`RS256` by default in `JWKSOAuthKeyring`) |
| `PrivateKeyring` (type) | `@keycardai/oauth/keyring` | Interface for private key access (signing) |

### JWT Signing & Verification

| Export | Import Path | Description |
|---|---|---|
| `JWTSigner` | `@keycardai/oauth/jwt/signer` | Signs JWTs with RS256 using a private keyring |
| `JWTVerifier` | `@keycardai/oauth/jwt/verifier` | Verifies JWT signatures against JWKS public keys |
| `JWTClaims` (type) | `@keycardai/oauth/jwt/signer` | Standard JWT claims (iss, sub, aud, exp, etc.) |

### Discovery & Token Exchange

| Export | Import Path | Description |
|---|---|---|
| `fetchAuthorizationServerMetadata` | `@keycardai/oauth/discovery` | Fetches `.well-known/oauth-authorization-server` metadata |
| `TokenExchangeClient` | `@keycardai/oauth/tokenExchange` | RFC 8693 token exchange client with auto-discovery, plus `impersonate()` for substitute-user exchange |
| `TokenType` | `@keycardai/oauth/tokenExchange` | URN constants: `ACCESS_TOKEN`, `SUBSTITUTE_USER` |
| `tokenPresentation` | `@keycardai/oauth/credentialPlacement` | The headers, query parameters and cookies that send a token response's credential, or a `CredentialPlacementError` |
| `defaultAllowHeader`, `defaultAllowRedirect` | `@keycardai/oauth/credentialPlacement` | The default header and redirect checks for placement and `AccessContext.httpClient` |
| `requireBearerToken` | `@keycardai/oauth/credentialPlacement` | Throws `unsupported_token_type` unless a token response is `Bearer`. For code that sends the token as `Authorization: Bearer` |
| `omitTokenExchangeSecrets` | `@keycardai/oauth/tokenExchange` | Returns a prepared `TokenExchangeRequest` that `console.log` and `util.inspect` print without `subjectToken`, `actorToken`, and `clientAssertion`. Credentials call it on the request they prepare |
| `buildSubstituteUserToken` | `@keycardai/oauth/jwt/substituteUser` | Builds the unsigned subject JWT for impersonation calls |
| `registerClient` | `@keycardai/oauth/registration` | RFC 7591 dynamic client registration with auto-discovery |

### PKCE (RFC 7636)

| Export | Import Path | Description |
|---|---|---|
| `generateCodeVerifier` | `@keycardai/oauth/pkce` | Generates a 43-char random code verifier (RFC 7636 §4.1) |
| `generateCodeChallenge` | `@keycardai/oauth/pkce` | Computes S256 or plain code challenge from a verifier (RFC 7636 §4.2) |
| `generatePkcePair` | `@keycardai/oauth/pkce` | Convenience: generates verifier + challenge in one call |
| `exchangeAuthorizationCode` | `@keycardai/oauth/pkce` | Exchanges an authorization code with code_verifier at the token endpoint, as a public client, with a client secret, or with a `credential` |
| `authenticate` | `@keycardai/oauth/pkce` | Full browser-launch and loopback-callback flow. **Node.js only** |
| `Pkce` (type) | `@keycardai/oauth/pkce` | `{ codeVerifier, codeChallenge, codeChallengeMethod }` |
| `beginAuthorization` | `@keycardai/oauth/webApp` | Web-app flow: builds the authorize URL and returns `{ url, state, codeVerifier, resources }` |
| `completeAuthorization` | `@keycardai/oauth/webApp` | Web-app flow: validates the callback and exchanges the code |
| `AuthorizationRedirect` (type) | `@keycardai/oauth/webApp` | Begin-step result the application stores until the callback |
| `refreshAuthorization` | `@keycardai/oauth/webApp` | Renews a grant with its `refresh_token`, as a public client, with a client secret, or with a `credential` |

### Device Authorization Grant (RFC 8628)

| Export | Import Path | Description |
|---|---|---|
| `requestDeviceAuthorization` | `@keycardai/oauth/deviceAuthorization` | Asks the zone for a device code and a user code |
| `DeviceAuthorizationClient` | `@keycardai/oauth/deviceAuthorization` | Binds the credential for device authorization, polling, and waiting |
| `pollDeviceToken` | `@keycardai/oauth/deviceAuthorization` | Polls the token endpoint once |
| `waitForDeviceToken` | `@keycardai/oauth/deviceAuthorization` | Polls until the person approves or denies, per RFC 8628 §3.5 |
| `DeviceAuthorization` (type) | `@keycardai/oauth/deviceAuthorization` | The device authorization response, with `expiresAt` computed from the clock |
| `Clock` (type), `systemClock` | `@keycardai/oauth/deviceAuthorization` | Time source and timer; inject a fake in tests |

### UserInfo (OIDC Core 1.0)

| Export | Import Path | Description |
|---|---|---|
| `fetchUserInfo` | `@keycardai/oauth/userinfo` | Fetches the signed-in user's claims from the discovered `userinfo_endpoint` |
| `UserInfoResponse` (type) | `@keycardai/oauth/userinfo` | `{ sub, claims }` — all returned claims, unfiltered |

### Token Introspection

| Export | Import Path | Description |
|---|---|---|
| `introspectToken` | `@keycardai/oauth/tokenIntrospection` | Checks a token's current status at the discovered introspection endpoint |
| `TokenIntrospection` (type) | `@keycardai/oauth/tokenIntrospection` | Active status and, when active, the returned claims with parsed scopes |
| `TokenIntrospectionHTTPError` | `@keycardai/oauth` | An HTTP or transport failure with a `retryable` classification |

### Local Agent Token Source

| Export | Import Path | Description |
|---|---|---|
| `AgentTokenSource` | `@keycardai/oauth/agent` | Gets a resource token from the local Keycard agent over its Unix socket. **Node.js only** |
| `ResourceTokenSource` (type) | `@keycardai/oauth/agent` | `resourceToken(resource, { scopes, signal })`, the interface `AgentTokenSource` implements |
| `resourceTransport` | `@keycardai/oauth/agent` | Returns a `fetch` that sets `Authorization: Bearer` from a source on requests to one resource's origin |

### Server-tier Primitives

| Export | Import Path | Description |
|---|---|---|
| `TokenVerifier` | `@keycardai/oauth/server` | High-level JWT verifier with JWKS discovery, multi-zone, audience and scope validation; returns `AccessToken \| null` |
| `AccessToken` (type) | `@keycardai/oauth/server` | Verified token shape (`token`, `clientId`, `scopes`, `expiresAt?`, `resource?`) |
| `AccessContext` | `@keycardai/oauth/server` | Non-throwing per-resource token container with partial-error tracking. `fetch` and `httpClient()` send each token to its resource |
| `ClientSecret` | `@keycardai/oauth/server` | Application credential provider; supports `(clientId, clientSecret)`, tuple, or `Record<issuerUrl, [id, secret]>` |
| `WorkloadIdentity` | `@keycardai/oauth/server` | Application credential using a platform-signed OIDC token from a pluggable source; optional `clientId` names the Keycard application credential |
| `FileTokenSource` | `@keycardai/oauth/server` | Token source for projected token files (EKS, AKS, Kubernetes projected tokens). **Node.js only** |
| `GCPMetadataTokenSource` | `@keycardai/oauth/server` | Token source for the GCP metadata server (GKE, GCE, Cloud Run) |
| `FlyTokenSource` | `@keycardai/oauth/server` | Token source for the Fly.io Machines API Unix socket. **Node.js only** |
| `EKSWorkloadIdentity` | `@keycardai/oauth/server` | Deprecated: `WorkloadIdentity` with a `FileTokenSource` limited to EKS env discovery |
| `ApplicationCredential` (type) | `@keycardai/oauth/credentials` | Interface for credential providers. The optional `clientAuthentication(issuer, endpoint)` returns the headers and form fields that authenticate one request. The optional `checkClientAuthentication()` throws `ConfigurationError` before any request when the credential cannot do so |
| `providesClientAuthentication` | `@keycardai/oauth/credentials` | Reports whether a credential provides `clientAuthentication` |
| `basicAuthorization` | `@keycardai/oauth/credentials` | Builds the HTTP Basic `Authorization` header value from a client ID and secret; also exported from `@keycardai/oauth` |
| `createClientAuthentication` | `@keycardai/oauth/credentials` | Builds a `ClientAuthentication` from headers and form fields. `console.log` and `util.inspect` print the field names, not the values |

### Errors

| Export | Import Path | Description |
|---|---|---|
| `HTTPError` | `@keycardai/oauth/errors` | Base HTTP error |
| `BadRequestError` | `@keycardai/oauth/errors` | 400 Bad Request |
| `UnauthorizedError` | `@keycardai/oauth/errors` | 401 Unauthorized |
| `OAuthError` | `@keycardai/oauth/errors` | OAuth error with error code and URI |
| `InvalidTokenError` | `@keycardai/oauth/errors` | Token validation failure |
| `InsufficientScopeError` | `@keycardai/oauth/errors` | Missing required scopes |
| `ResourceAccessError` | `@keycardai/oauth/errors` | Thrown by `AccessContext.access()` on missing or failed resource |
| `CredentialPlacementError` | `@keycardai/oauth/errors` | A credential was not placed or not sent; `reason` names the rule, `retryable` is `false` |
| `AuthProviderConfigurationError` | `@keycardai/oauth/errors` | Configuration guard for auth providers |
| `AuthorizationDeniedError` | `@keycardai/oauth/errors` | Web-app callback carried an OAuth `error` (e.g. `access_denied`) |
| `StateMismatchError` | `@keycardai/oauth/errors` | Web-app callback `state` is absent or does not match the stored value |
| `DeviceGrantError` | `@keycardai/oauth/errors` | Device grant failure, with `errorCode`, `errorDescription`, `status`, and `retryable` |
| `DevicePollError` | `@keycardai/oauth/errors` | `waitForDeviceToken` stopped on a network error, 5xx, or 429; has `interval` and the original failure as `cause` |
| `PERMANENT_ERROR_CODES`, `isPermanentErrorCode` | `@keycardai/oauth/errors` | OAuth error codes that are not retryable, except on HTTP 429 or 5xx; classifies a bare error code |
| `NetworkError` | `@keycardai/oauth/errors` | A server could not be reached or the connection failed mid-response; `retryable` is `true`, the transport error is `cause` |
| `AgentError` | `@keycardai/oauth/errors` | The local Keycard agent refused; `code` is the Connect code, usually one of `AgentErrorCode`, `retryable` for `resource_exhausted` and `unavailable` |
| `AgentResponseError` | `@keycardai/oauth/errors` | The local Keycard agent answered 200 with an unusable response, including one over 1 MiB |
| `isDeclined`, `isRateLimited`, `isPrompterUnavailable`, `isAuthorizationRequired`, `isApplicationNotFound`, `isUnavailable` | `@keycardai/oauth/errors` | Match an `AgentError` code anywhere on an error's `cause` chain |

### Utilities

| Export | Import Path | Description |
|---|---|---|
| `base64url` | `@keycardai/oauth/base64url` | Base64url encode/decode utilities |

## Related Packages

- [`@keycardai/mcp`](../mcp/) — MCP-specific OAuth integration with Express middleware, bearer auth, and delegated access
- [`@keycardai/sdk`](../sdk/) — Aggregate package re-exporting from both oauth and mcp
- [Keycard TypeScript SDK](../../README.md) — Root documentation with full quick start guide
