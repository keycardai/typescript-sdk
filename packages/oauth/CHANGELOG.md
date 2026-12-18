## 0.47.0-keycardai-oauth (2026-12-17)
- feat(oauth): accept pre-discovered metadata in token clients (SDK-266) (#573)

## 0.46.4-keycardai-oauth (2026-12-16)
- fix(oauth): preserve HTTP status on authorization-server errors (SDK-260) (#572)

## 0.46.3-keycardai-oauth (2026-12-16)
- fix(oauth): strip Authorization on no-resource redirects (SDK-224) (#563)
- test(oauth): cover an empty Basic user_id in row 43 (SDK-231) (#564)

## 0.46.2-keycardai-oauth (2026-12-16)
- fix(oauth): require HTTPS or loopback HTTP for authorization-server URLs (#562)

## 0.46.1-keycardai-oauth (2026-12-15)
- fix(oauth): require HTTPS issuers for token revocation (#552)

## 0.46.0-keycardai-oauth (2026-12-09)

### BREAKING CHANGE

- feat(oauth)!: send Keycard-API-Key and Keycard-Password credentials (ECO-541) (#511)

  a token response with a token_type that is not a
  string fails with invalid_response instead of defaulting to Bearer.

## 0.45.0-keycardai-oauth (2026-12-08)
- feat(oauth): verify ES256 and ML-DSA JWTs (#512)

## 0.44.1-keycardai-oauth (2026-12-03)
- fix(oauth): skip JWKS entries the keyring cannot use (SDK-190) (#497)
- test(oauth): cover offline-access conformance (#494)

## 0.44.0-keycardai-oauth (2026-12-02)
- feat(oauth): get a resource token from the local Keycard agent (#351)

## 0.43.1-keycardai-oauth (2026-12-01)
- fix(oauth): trim trailing slashes without a regex and bump vulnerable dependencies (#481)

## 0.43.0-keycardai-oauth (2026-11-26)


- feat(oauth): token introspection in the bearer middleware (#468)
- Adds the bearer introspection checker that @keycardai/express and @keycardai/cloudflare use, per bearer-token-verification-middleware spec-version 8 (spec#101, ID-882).

## 0.42.0-keycardai-oauth (2026-11-26)


- feat(oauth): add token introspection (ID-881) (#466)
- * feat(oauth): add token introspection (ID-881)
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(oauth): require HTTPS for introspection discovery
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(oauth): tolerate malformed optional introspection claims
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## 0.41.1-keycardai-oauth (2026-11-26)


- fix(oauth): attach KEYCARD_CLIENT_ID to a discovered web identity credential (#455)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## 0.41.0-keycardai-oauth (2026-11-26)


- fix(oauth)!: classify workload identity source retryability (#453)
- * fix(oauth)!: classify workload identity source retryability
- Custom token sources must set retryable: true on WorkloadIdentityRuntimeError for failures that should be retried.
- * fix(cursor-agent-sdk): classify transient OIDC helper failures
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.40.0-keycardai-oauth (2026-11-26)


- feat(oauth)!: bind credentials to grant clients (#428)
- * feat(oauth): bind credentials to grant clients
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * feat(oauth): preserve getAuth-only client credentials
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * feat(oauth): preserve device client option defaults
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## 0.39.0-keycardai-oauth (2026-11-26)


- feat(oauth): discover the application credential from the environment (SDK-6) (#424)
- Implements keycardai/keycard-sdk-spec credential-discovery.md v2
- Refs SDK-6
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.38.1-keycardai-oauth (2026-11-26)


- fix(oauth): leave tokens, client secrets, and verifiers out of printed values (#353)
- * fix(oauth): leave secrets out of printed ClientAuthentication and DeviceAuthorization
- createClientAuthentication builds a ClientAuthentication that
console.log and util.inspect print with header and form field names
only. ClientSecret, WebIdentity, and WorkloadIdentity use it. It is
exported so credentials in other packages can use it.
- requestDeviceAuthorization returns a DeviceAuthorization that prints
every field except deviceCode. A public client redeems a device code
with client_id alone (RFC 8628 section 3.4).
- The hook is a non-enumerable Symbol.for("nodejs.util.inspect.custom")
property. JSON.stringify, object spread, and Object.keys do not see
it, so a persisted DeviceAuthorization keeps deviceCode.
- ECO-529
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(oauth): leave tokens, verifiers, and client secrets out of printed values
- util.inspect and console.log print these values without their secrets.
JSON.stringify still writes every field.
- - TokenResponse from deserializeTokenResponse: accessToken,
  refreshToken, idToken.
- AccessToken from TokenVerifier: token.
- TokenExchangeRequest from the ClientSecret, WebIdentity, and
  WorkloadIdentity credentials: subjectToken, actorToken,
  clientAssertion. omitTokenExchangeSecrets is exported for other
  credentials.
- Pkce from generatePkcePair, and AuthorizationRedirect from
  beginAuthorization: codeVerifier.
- ClientRegistrationResponse from registerClient: clientSecret,
  registrationAccessToken, and the same fields in raw.
- ECO-529
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(mcp): leave the bearer token out of printed AuthInfo
- JWTOAuthTokenVerifier returns an AuthInfo that util.inspect and
console.log print without token. JSON.stringify still writes it.
- ECO-529
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(oauth): leave clientSecret out of printed ClientSecret.getAuth
- ClientSecret.getAuth returns { clientId, clientSecret } that
util.inspect and console.log print without clientSecret.
- ECO-529
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(eve): leave tokens out of printed grants and token results
- An AuthorizedGrant this package builds prints without accessToken and
refreshToken, and a TokenResult from the connection auths and
interactive prints without token. JSON.stringify still writes them.
- ECO-529
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(cursor-agent-sdk): leave the bearer token out of printed connection auth results
- A ConnectionAuthResult from impersonate, asSelf, and onBehalfOf prints
the header names only.
- ECO-529
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(cloudflare): leave secrets out of printed Workers credential results
- WorkersClientSecret.getAuth prints without clientSecret. The
TokenExchangeRequest from WorkersClientSecret and WorkersWebIdentity
prints without subjectToken, actorToken, and clientAssertion.
- ECO-529
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * test(oauth): name printed tests by spec row, show aud, and print an actor token request
- The printed AccessToken and mcp AuthInfo now carry aud from main, so the
expected forms include it. Tests name spec rows 9, 38, and 27, and a row 27
case prints a TokenExchangeRequest with subjectToken and actorToken.
- ECO-529
- * fix(eve): leave codeVerifier out of the printed resume state
- interactive's KeycardResumeState prints without codeVerifier. The hook is
non-enumerable, so the journaled JSON keeps the verifier.
- ECO-529
- * fix(cloudflare): leave the bearer token out of the printed AuthInfo
- verifyBearerToken returns an AuthInfo that util.inspect prints without
token.
- ECO-529
- * fix(langchain): leave the subject token out of the printed ServedCaller
- callerFromRuntime returns a ServedCaller that util.inspect prints without
subjectToken. The package has its own copy of the helper, so it does not
need an @keycardai/oauth floor bump.
- ECO-529
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.38.0-keycardai-oauth (2026-11-26)


- feat(oauth): export basicAuthorization (#433)
- * feat(oauth): export basicAuthorization
- * feat(oauth): export basicAuthorization from the credentials entry point
- * docs(oauth): document the basicAuthorization export
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.37.0-keycardai-oauth (2026-11-26)


- feat(oauth): actor token source on the token exchange client (SDK-99) (#426)
- * feat(oauth): actor token source on the token exchange client (SDK-99)
- Implements keycardai/keycard-sdk-spec token-exchange.md rows 23-26
- Refs SDK-99
- * fix(oauth): preserve workload token source receiver (SDK-99)
- Refs SDK-99
- * fix(oauth): resolve missing actor tokens from the source (SDK-99)
- Refs SDK-99
- * fix(oauth): classify GCP metadata failures by cause (SDK-99)
- Refs SDK-99
- * fix(oauth): validate configured actor token sources (SDK-99)
- Refs SDK-99
- * fix(oauth): classify expired GCP metadata aborts as retryable (SDK-99)
- Refs SDK-99
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.36.0-keycardai-oauth (2026-11-25)


- feat(oauth): token revocation (ID-881) (#422)
- * feat(oauth): token revocation (ID-881)
- Implement specs/oauth-client/token-revocation.md (unit rows 1-15) and specs/oauth-client/authorization-server-discovery.md (unit rows 12-13).
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): require HTTPS for token revocation
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): classify token revocation timeouts as retryable
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): tolerate malformed revocation metadata in discovery
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.35.3-keycardai-oauth (2026-11-25)


- fix(oauth): pace retries for cached metadata fetches (#396)
- Pace discovery and JWKS retries in TokenEndpointResolver and JWKSOAuthKeyring per keycard-sdk-spec#142: honor Retry-After on 429 and 503, back off on 5xx and transport failures, and start no delay for a 429 without Retry-After. An oversized body (keycard-sdk-spec#141) follows its status: retryable on 200, 429 and 5xx, with no Retry-After since the body is discarded. Device discovery keeps no pacing state in TypeScript.
- Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.35.2-keycardai-oauth (2026-11-25)


- fix(oauth): cap decoded authorization-server responses at 1 MiB (#395)
- * fix(oauth): cap decoded authorization-server responses at 1 MiB
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * test(oauth): cover oversized 200 and 400 device polls in poll until done
- Device row 36: after slow_down, an oversized 200 or 400 returns invalid_response directly, without a DevicePollError or interval (keycard-sdk-spec#141).
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.35.1-keycardai-oauth (2026-11-25)


- fix(oauth): reject pre-discovered metadata for another issuer (#394)
- The device grant operations and refreshAuthorization now compare metadata.issuer with the issuer argument, ignoring a trailing slash, and throw ConfigurationError on a mismatch before client authentication or any request. On a match the credential still gets the issuer argument as supplied.
- Implements keycard-sdk-spec#140, specs/oauth-client/device-authorization.md unit row 35 and the base rule for a caller-supplied issuer and metadata. SDK-124.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.35.0-keycardai-oauth (2026-11-25)


- feat(oauth): add a read-only WorkloadIdentity.clientId getter (SDK-146) (#393)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.34.0-keycardai-oauth (2026-11-25)


- fix(oauth)!: reject request client IDs with Basic token exchange (#392)
- * fix(oauth)!: reject request client IDs with Basic token exchange
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): throw ConfigurationError for a request clientId with Basic token exchange
- Resolve the issuer as options.issuer or the client's issuer before the guard, so a multi-zone ClientSecret without a per-call issuer is rejected before discovery too (keycard-sdk-spec#138).
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.33.1-keycardai-oauth (2026-11-25)


- fix(oauth): exchangeToken sends an assertion credential's prepared client authentication (#391)
- When a credential has no shared secret for the issuer and the request carries no client assertion, exchangeToken takes clientAssertion, clientAssertionType and clientId from the credential's prepareTokenExchangeRequest, resolving one issuer (options.issuer or the client's issuer) for both Basic and assertion authentication (keycard-sdk-spec#137).
- Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.33.0-keycardai-oauth (2026-11-25)


- feat(oauth): accept multiple bearer token audiences (#390)
- * feat(oauth): accept multiple bearer token audiences
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(mcp): reject explicitly empty bearer audiences
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(cloudflare): reject explicitly empty bearer audiences
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(cloudflare): reject empty audiences when creating a worker
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.32.0-keycardai-oauth (2026-11-25)


- feat(oauth): carry HTTP status and network causes on token endpoint errors (SDK-147) (#398)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.31.0-keycardai-oauth (2026-11-25)


- feat(oauth): expose verified audience and actor claims (#387)
- * feat(oauth): expose verified audience and actor claims
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * feat(mcp): expose verified audience and actor claims
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * feat(cloudflare): expose verified audience and actor claims
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## 0.30.0-keycardai-oauth (2026-11-25)


- fix(oauth): recheck device code expiry after waiting (#386)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- feat(oauth): preserve authorization server error reasons (#385)
- * fix(oauth): preserve authorization server error reasons
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(express): preserve reasons in grant errors
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(mcp): preserve reasons in grant errors
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## 0.29.1-keycardai-oauth (2026-11-25)


- fix(oauth): merge and deduplicate authorize URL resources (#383)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## 0.29.0-keycardai-oauth (2026-11-22)


- fix(oauth)!: require an issuer allow-list before sending client auth to a challenge-resolved issuer (#357)
- * fix(oauth): require allowedIssuers before sending client auth to a challenge-resolved issuer
- authenticateFromChallenge takes the issuer from the protected resource's
metadata. With clientSecret or credential set, it now requires
allowedIssuers and checks the resolved issuer against it before any
request to that issuer. SDK-120.
- * fix(oauth): use a multi-zone ClientSecret's zone issuers as the challenge allow-list
- When allowedIssuers is unset and the credential is a multi-zone
ClientSecret, authenticateFromChallenge checks the resolved issuer
against the credential's zone issuers. An explicit allowedIssuers wins.
SDK-120.
- ---------
- Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.28.0-keycardai-oauth (2026-11-19)


- feat(oauth): workload identity client_id on client credentials and code exchange (#352)
- Authenticate the authorization code exchange, completeAuthorization, and
authenticate with a credential in place of a client secret.
- Require clientId on a WorkloadIdentity used for the interactive grants
(authorization code, refresh, device) through checkClientAuthentication.
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

## 0.27.0-keycardai-oauth (2026-11-13)


- feat(oauth): poll until done for the device grant (#343)
- * feat(oauth): poll until done for the device grant
- `waitForDeviceToken` polls until the person approves or denies, following
RFC 8628 §3.5. It waits the interval before each poll, polls again on
`authorization_pending`, and adds 5 seconds to the interval on `slow_down`.
When the next poll would start after `expiresAt`, it throws
`DeviceGrantError` `expired_token` without sending that poll.
- A network error, a timeout, a 5xx, or a 429 stops the loop with
`DevicePollError`. The error has the next `interval` and the original
failure as `cause`. To resume, call `waitForDeviceToken` again with that
`interval`, or a larger one after a timeout. Any other failure is thrown
as is.
- `timeoutMs` bounds each request but not the waits, also when the caller's
signal has a longer deadline. Aborting the signal ends the wait or the
request in flight, and no request is sent after the abort. `Clock` gets a
`sleep` method, so tests run the loop without real delays.
- A persisted `DeviceAuthorization` whose `interval` is not a positive
integer throws `ConfigurationError` before any request.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(oauth): device grant interval check and 429 or 5xx retryability
- `waitForDeviceToken` throws `ConfigurationError` for an `interval` that is
not a positive integer, such as 7.5, NaN, or a string. A value below
`authorization.interval` still throws.
- `DeviceGrantError` is retryable for a 429 or 5xx, whatever its error code.
The OAuth error that is the cause of a `DevicePollError` is retryable too,
so the two agree. `RefreshGrantError` follows the same rule.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- feat(oauth): device authorization request and single poll (#342)
- * feat(oauth): device authorization request and single poll
- Adds the device side of the RFC 8628 device authorization grant, in
`@keycardai/oauth/deviceAuthorization`.
- - `requestDeviceAuthorization` asks the zone for a device code and a user
  code. It returns a `DeviceAuthorization`, a plain value whose `expiresAt`
  comes from an injectable `Clock`.
- `pollDeviceToken` polls the token endpoint once. It requires `metadata`,
  so a caller's poll loop does not fetch discovery on every poll.
- Both authenticate with a `credential` or as a public `clientId`. The options
type requires exactly one of them.
- Configuration problems throw `ConfigurationError` before any request,
including an endpoint or an issuer that is not an http or https URL. An
error from the credential is thrown as is. Every other failure throws
`DeviceGrantError` with the server's `error` code, or `invalid_response`
for a malformed response, an HTTP error without an OAuth body, a network
error, a timeout, or a failed discovery request. A timeout while reading
the response body is a network error.
- A failed discovery request is `retryable` for a network error, a timeout,
a 5xx, or a 429, and not for any other status, a malformed document, or an
issuer mismatch (base spec, "Metadata failures are not sticky"). Its
`cause` is the discovery error. An abort during discovery rejects with
`signal.reason`. `fetchAuthorizationServerMetadata` throws a failure to
read the body as is, so a timeout there is not reported as malformed JSON.
- `device_authorization_endpoint` is typed in discovery metadata.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * feat(oauth): pollDeviceToken discovers when metadata is not set
- `pollDeviceToken` takes an issuer or metadata, as the spec's poll inputs
say. Without `metadata`, each call discovers it first, the same way
`requestDeviceAuthorization` does. A caller that polls in its own loop
passes `metadata` so it does not discover on every poll. A failed
discovery throws `DeviceGrantError` `invalid_response`.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- feat(oauth): refresh with a credential (#341)
- `refreshAuthorization` takes a `credential` in place of `clientId` and
`clientSecret`. It authenticates the refresh with the credential's
`clientAuthentication`, called with the token endpoint. A device that got
its refresh token from the device grant redeems it this way, with
`resources` set to get a token for one resource.
- The options are `RefreshAuthorizationOptions`, unchanged for a client
with `clientId`, or the new `RefreshWithCredentialOptions`. Both extend
`RefreshOptionsBase`. Each declares the other's client fields as `never`,
so the compiler rejects a `credential` together with `clientId` or
`clientSecret`. At run time, those combinations, an empty `clientId`, and
a credential without `clientAuthentication` throw `ConfigurationError`
before any request.
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- feat(oauth): client authentication on credentials (#340)
- `ApplicationCredential` gets an optional `clientAuthentication(issuer,
endpoint)`. It returns the headers and form fields that authenticate the
client on one request to the zone, and never a grant parameter such as
`grant_type`. Callers call it once per request.
- - `ClientSecret` returns an HTTP Basic header.
- `WebIdentity` signs a new `client_assertion` per call, with `aud` set to
  the endpoint the request goes to.
- `WorkloadIdentity` sends the platform token as `client_assertion`, and
  `client_id` when one is configured.
- The optional `checkClientAuthentication()` throws `ConfigurationError` when
the credential cannot authenticate, such as a `WebIdentity` without
`clientId`. `requireClientAuthentication` requires `clientAuthentication`
and runs `checkClientAuthentication`. An operation calls it before it sends
any request, including discovery.
- Both methods are optional. Credentials implemented outside the SDK, such as
`WorkersClientSecret` in `@keycardai/cloudflare`, compile unchanged.
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- feat(oauth): export the permanent error codes (#339)
- * feat(oauth): export the permanent error codes
- `PERMANENT_ERROR_CODES` lists the OAuth error codes that no retry can
change: `access_denied`, `expired_token`, `insufficient_authorization`, and
`invalid_client`. The array is frozen. It and `isPermanentErrorCode` are
exported from `@keycardai/oauth` and `@keycardai/oauth/errors`. A consumer
that has only an error code, such as one read back from a queue, classifies
it the same way the SDK does. The base spec's Retryability section asks for
the set to be exported by name.
- `RefreshGrantError` is not retryable for a permanent code, also when it
arrives on a 5xx or 429.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(oauth): a 429 or 5xx refresh failure is retryable whatever its code
- The HTTP status decides before the error code. `RefreshGrantError` is
retryable for a 429 or 5xx, also when the body has a code in
`PERMANENT_ERROR_CODES`, and not retryable for any other 4xx. The device
grant's `DevicePollError` classifies the same response the same way.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- fix(oauth): percent-encode the client ID and secret in HTTP Basic (#338)
- RFC 6749 §2.3.1 encodes the client ID and secret before they go into the
Basic credential. The SDK encoded neither. A client ID with a colon split
in the wrong place on the server, a secret with `%` decoded to a different
value, and a character outside Latin-1 made `btoa` throw.
- The four call sites now use `basicAuthorization`, which encodes each half
with `encodeURIComponent`. A space becomes `%20`. Each half decodes to the
original with an RFC 6749 Appendix B form decoder, and with the
`decodeURIComponent` that Keycard zones use (svc-sts
`packages/w3/src/auth/basic.js`).
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- fix(oauth): close the loopback callback connection (#337)
- The loopback server answers one request. The callback response now sends
`Connection: close`, so Node ends the socket once the response is written.
Before, the idle keep-alive socket stayed open until the server's
keep-alive timeout, and kept a Jest worker running after the oauth test
suite finished. A test now checks that the callback socket closes.
- The timeout test in `pkce.test.ts` passes a no-op `openBrowser`, so the
test run does not open a browser tab.
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

## 0.26.6-keycardai-oauth (2026-11-06)


- fix(oauth): move to zod 4 (#333)
- zod ^3.25.74 to ^4.6.6: every zod release below 4.6.6 is covered by GHSA-mrhx-c7xc-m3w5 and 3.x has no patched release. discovery.ts writes the authorization server metadata schema with z.looseObject instead of z.object().passthrough(); keyring.ts (object, extend, array, union) needs no change. The inferred OAuthAuthorizationServerMetadata type is unchanged: declared keys keep their types and extra keys are unknown on both majors. SDK-33, #330.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.26.5-keycardai-oauth (2026-11-06)


- fix(oauth): time out every request to the zone after 10 seconds by default (#321)
- requestSignal combines the caller's signal with AbortSignal.timeout (default 10 seconds, timeoutMs: 0 disables) for discovery, authorization-code and refresh redemption (pkce, webApp), challenge metadata, userinfo and registration, so no request to the authorization server waits forever while a caller's own abort still wins. Completes #310. SDK-93.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.26.4-keycardai-oauth (2026-11-06)


- fix(oauth): time out token requests from the token clients (#310)
- ClientCredentialsClient.requestToken and TokenExchangeClient.exchangeToken
(and impersonate, which goes through it) POSTed to the token endpoint with
no signal, so a zone that accepts the connection and never answers held
the caller forever. Token endpoint discovery in the same clients already
used AbortSignal.timeout.
- Both clients take fetchTimeoutMs (default 10s, as discovery and the JWKS
keyring) and apply it to the token request. The option is passed on to
TokenEndpointResolver, which already read it, so one setting now bounds
discovery and the token request alike.
- fix(oauth): throttle JWKS refetches for unknown key ids (#309)
- JWKSOAuthKeyring fetched the JWKS on every key() call whose kid was not
cached. The checks JWTVerifier runs before the keyring read only unsigned
claims, so a forged token naming a random kid cost one fetch from the zone
per request.
- The keyring now keeps the last key set fetched from each jwks_uri for
keyTtlMs. A kid in that set is imported without a fetch; a kid missing from
it refetches at most once per jwksRefetchCooldownMs (default 30s, as jose's
remote JWKS). Concurrent misses for different kids share one fetch.
invalidate() and clear() drop the cached set too.

## 0.26.3-keycardai-oauth (2026-10-20)


- fix(oauth): impersonate() authenticates with the credential's client assertion (ECO-455) (#265)
- * fix(oauth): impersonate() authenticates with the credential's client assertion (ECO-455)
- impersonate() built its request by hand and only applied Basic auth from getAuth(), so WorkloadIdentity, EKSWorkloadIdentity and WebIdentity sent the substitute-user exchange unauthenticated. It now builds the request through credential.prepareTokenExchangeRequest() with the resolved token endpoint and per-call issuer, keeping every client-auth field and overriding subject_token_type to substitute-user. Basic auth and the no-credential path are unchanged.
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): drop the eve wire-level impersonation test until eve's oauth floor includes this fix
- The sibling-floors job runs @keycardai/eve against its declared @keycardai/oauth floor (0.26.2), where impersonate() still ignores the credential's assertion, so the eve test can only land once the oauth release ships and eve's floor moves. The oauth package tests cover the behavior.
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.26.2-keycardai-oauth (2026-10-12)


- fix(oauth): TokenVerifier throws when the zone's keys or metadata can't be fetched (SDK-20) (#230)
- verifyToken and verifyTokenForZone still resolve to null for an invalid token, including a kid absent from a JWKS that loaded. When verification can't complete because the zone's JWKS or authorization-server metadata couldn't be fetched, the error now propagates instead of reading as an invalid token, so bearer middleware can answer 503 and the client keeps its token.

## 0.26.1-keycardai-oauth (2026-10-09)


- fix(oauth): verifyTokenForZone accepts only DNS-label zone ids (ECO-156) (#215)
- verifyTokenForZone fails any zone id that isn't a DNS label (1 to 63 letters, digits, and hyphens, no leading or trailing hyphen) before building an issuer or consulting the keyring. Every Keycard zone id passes.

## 0.26.0-keycardai-oauth (2026-10-06)


- feat(oauth): throw a typed ConfigurationError when discovery lacks a required endpoint (SDK-16) (#209)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.25.0-keycardai-oauth (2026-09-17)


- feat(oauth): refresh an authorization-code grant (ECO-416) (#190)
- * feat(oauth): refresh an authorization-code grant (ECO-416)
- Adds refreshAuthorization(issuer, options) beside beginAuthorization and completeAuthorization. It posts grant_type=refresh_token to the token endpoint, authenticates the client the way completeAuthorization does, and returns the same TokenResponse, so a rotated refresh token comes back on refreshToken. Failures throw RefreshGrantError (an OAuthError) with retryable: invalid_grant and other 4xx are not retryable, transport failures and 5xx are.
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * feat(oauth): map a non-JSON refresh success body to RefreshGrantError
- A 2xx whose body is not JSON escaped as a raw SyntaxError, so a caller
classifying failures by RefreshGrantError.retryable could not see it. It is
now a non-retryable invalid_response with the status and cause attached.
- Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>
- * test(oauth): place the non-JSON refresh body test in the refreshAuthorization block
- Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry-Osakwe <larryosak@gmail.com>
Co-authored-by: Claude Fable 5.1 <noreply@anthropic.com>

## 0.24.1-keycardai-oauth (2026-09-17)


- fix(oauth): warn once when a TokenVerifier is built without an audience (SDK-4) (#183)
- TokenVerifier now console.warns once per instance when options.audience
is undefined, naming the option to set. Behavior with an audience is
unchanged; no signature change.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.24.0-keycardai-oauth (2026-09-05)


- feat(oauth): token-endpoint discovery failures are not sticky
- Implements keycard-sdk-spec's metadata-failures-are-not-sticky contract for the TS token clients, mirroring go-sdk #45 (ECO-366). TokenExchangeClient and ClientCredentialsClient stored the discovery promise before it settled and never cleared it on rejection, so one transient failure rejected every later call for the client's lifetime. Both now share a TokenEndpointResolver: success cached for discoveryTtlMs (1 hour default), deterministic failures (4xx except 429, issuer mismatch, malformed metadata, missing token_endpoint) remembered for at most negativeTtlMs (1 minute default, capped by discoveryTtlMs, 0 disables), transients never cached. The shared fetch is bounded by an internal timeout, never a caller's signal. Discovery failures surface as TokenEndpointDiscoveryError carrying retryable, converging with the ECO-360 classification work.

## 0.23.0-keycardai-oauth (2026-09-05)


- feat(oauth): expose the caller identity claims on the auth context
- AccessToken gains sub, subProfile, and keycardAppId, populated by TokenVerifier from the verified claims; @keycardai/express inherits them on req.auth with no source change, and @keycardai/cloudflare's AuthInfo carries subProfile and keycardAppId beside its existing subject. Implements the field set from keycard-sdk-spec specs/server-bearer-auth/bearer-token-verification-middleware.md (unit row 4), ruby-sdk #24 as the conforming reference. The Keycard claims are optional and undefined on tokens from other issuers, so non-Keycard tokens still verify.

## 0.22.0-keycardai-oauth (2026-08-31)


- feat(oauth): send client_id on the client-credentials grant (#159)
- The jwt-bearer assertion of a federation-rule WorkloadIdentity needs the
client_id form parameter for the zone to resolve the credential by
application ID.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.21.0-keycardai-oauth (2026-08-31)


- feat(oauth): web-app authorization flow with multi-resource begin and UserInfo (#155)
- Adds beginAuthorization/completeAuthorization and fetchUserInfo to @keycardai/oauth, plus typed OIDC fields on discovered metadata.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.20.0-keycardai-oauth (2026-07-16)


- feat(oauth): add WorkloadIdentity credential with pluggable subject token sources (#118)
- * feat(oauth): add WorkloadIdentity credential with pluggable subject token sources
- One generic WorkloadIdentity credential owns the exchange contract
(jwt-bearer client assertion, no basic auth, fresh fetch per exchange,
no caching). A one-method SubjectTokenSource interface is the only
per-platform code: FileTokenSource (EKS, AKS, Kubernetes projected
tokens), GCPMetadataTokenSource (GKE, GCE, Cloud Run), FlyTokenSource
(Fly Machines), or any bare function.
- The optional clientId option is sent as the client_id form parameter
alongside the assertion; token-federation application credentials
(KEP 108) are resolved by it. TokenExchangeRequest gains a clientId
field serialized as client_id.
- EKSWorkloadIdentity becomes a deprecated subclass over FileTokenSource
with unchanged signature and EKS-only env discovery. Its failures are
now typed WorkloadIdentity{Configuration,Runtime}Error (Error
subclasses) instead of plain Error, aligning the error taxonomy with
the spec.
- Implements the workload-identity spec (keycard-sdk-spec#39). ECO-111.
- * refactor(oauth): rename IdentityTokenSource from SubjectTokenSource
- The source returns the platform-issued OIDC identity token, which the
credential attaches as the client assertion. Naming it a subject token
collided with TokenExchangeRequest.subjectToken, which carries the
inbound user token on the RFC 8693 exchange.
- * fix(oauth): surface the Fly timeout error unwrapped; assert client_id on the wire
- The Machines API timeout error was re-wrapped by the error handler
with the generic unreachable-socket message, burying the timeout on
cause. Typed errors now pass through the handler untouched.
- Adds a wire-level test that clientId serializes as the client_id form
parameter on token exchange.
- * test(mcp): assert the typed error from the re-exported EKS credential
- EKSWorkloadIdentity failures are WorkloadIdentityConfigurationError
now that the credential wraps FileTokenSource; the test asserted the
old plain-Error message casing.

## 0.19.0-keycardai-oauth (2026-06-15)


- fix(oauth): raise typed OAuthError("invalid_response") on malformed token responses
- Token exchange, client credentials, authorization-code exchange, and
dynamic client registration now raise OAuthError with the
invalid_response code on a malformed or unparseable success/error body
(missing access_token, non-OK response with no parseable OAuth error,
non-JSON body, missing client_id), instead of a plain Error. This
matches the discovery path and Python, so a caller can switch on the
same discriminator across operations and SDKs.
- feat(oauth)!: key multi-zone credentials by issuer and rename the per-call selector
- ApplicationCredential.getAuth takes the zone issuer URL; multi-zone
ClientSecret maps are keyed by issuer URL with trailing-slash
normalization, fail-closed on unknown issuers. ExchangeOptions,
ImpersonateRequest, RequestTokenOptions, and
prepareTokenExchangeRequest name the per-call selector issuer.
- BREAKING CHANGE: multi-zone ClientSecret maps are keyed by issuer URL
instead of zone id, and the per-call zoneId selector is renamed issuer.

## 0.18.0-keycardai-oauth (2026-06-12)


- feat(oauth): add challenge-driven entry to the PKCE authenticate flow
- New resolveIssuerFromChallenge parses the RFC 9728 resource_metadata
parameter from a WWW-Authenticate header, fetches the protected-resource
metadata document, and returns authorization_servers[0] plus the
document resource. authenticateFromChallenge composes it with
authenticate, defaulting the resource to the resolved document value
when the caller does not set one.

## 0.17.0-keycardai-oauth (2026-06-12)


- feat(oauth): add AccessContext.merge for accumulating grant results
- merge(other) folds another context into this one: tokens and
per-resource errors accumulate (later wins per resource), an incoming
global error overwrites, and absence preserves the existing value. The
accessor surface is unchanged.

## 0.16.0-keycardai-oauth (2026-06-12)


- feat(oauth): default token_type to Bearer, parse id_token, add buildAuthorizeUrl
- Token responses now default token_type to Bearer when the server omits
the field (the RFC 6750 scheme name) and parse an optional id_token into
TokenResponse.idToken. The authorization-code exchange reuses the shared
token-response deserializer.
- New buildAuthorizeUrl(authorizationEndpoint, params) builds an
RFC 6749 section 4.1.1 + RFC 7636 authorize URL for callers that manage
the redirect themselves; authenticate now uses it internally.

## 0.14.0-keycardai-oauth (2026-06-12)


- feat(oauth): add ClientCredentialsClient
- Adds an RFC 6749 section 4.4 client credentials grant client.
ClientCredentialsClient takes the issuer and a static client id/secret
or an ApplicationCredential (with per-call zoneId resolution), lazily
discovers the token endpoint, and parses RFC 6749 error responses into
OAuthError. The token-response deserializer is now exported from the
token-exchange module and shared. ECO-43.

## 0.13.0-keycardai-oauth (2026-06-12)


- feat(oauth)!: add CSRF state to authenticate and align PKCE defaults
- The high-level authenticate flow now generates a random state value,
sends it on the authorization URL, and rejects redirects whose state
does not match (RFC 6749 section 10.12). An openBrowser option allows
supplying a custom launcher for the authorization URL.
- Defaults aligned with the Python SDK: loopback port 8765 (was 8080),
callback timeout 300s (was 60s), and code verifier length 128 (was 43).
generateCodeVerifier and generatePkcePair accept an explicit verifier
length within the RFC 7636 43-128 range.
- BREAKING CHANGE: the default loopback port is now 8765; clients whose
registered redirect URI pins http://localhost:8080/callback must pass
port: 8080 explicitly. Redirects without a matching state are rejected.

## 0.12.0-keycardai-oauth (2026-06-12)


- feat(oauth)!: WebIdentity signs the registered clientId as iss/sub and requires the token endpoint for aud
- Keycard svc-sts validates a private_key_jwt assertion by looking up the client
by `sub` (the registered application-credential identifier) and requires `aud`
to be the token endpoint URL (RFC 7523). WebIdentity now:
- takes a `clientId` (the registered credential identifier) and signs it as the
  assertion `iss`/`sub`; an explicit `resource_client_id` in the exchange
  authInfo still overrides. The prior fallback to the local serverName/key id
  is removed (it is not the registered client id).
- requires the token endpoint for `aud`, with no fallback to `iss` (a
  self-referential `aud` is rejected by the authorization server).
- TokenExchangeClient exposes `getTokenEndpoint()` so a caller can resolve the
discovered token endpoint to build the assertion before exchanging.
- Resolves the issuer/audience-resolution row of the web-identity spec (ECO-39).

## 0.11.0-keycardai-oauth (2026-06-11)


- feat(oauth): default WebIdentity key storage to ./server_keys with ./mcp_keys fallback (#76)
- WebIdentity defaulted its key-storage directory to ./mcp_keys. Default to
./server_keys instead (a generic server-identity credential, not MCP-specific),
matching the Python default. When storageDir is omitted, fall back to ./mcp_keys
if it exists and ./server_keys does not, so an existing deployment keeps its keys
after upgrade. An explicit storageDir is unaffected.
- Part of the web-identity spec default-storage-directory row (ECO-39).

## 0.10.0-keycardai-oauth (2026-06-11)


- feat(oauth): add registration-request auth (initial access token) to registerClient (#74)
- registerClient sent no Authorization header, so it could not register against
an authorization server whose registration endpoint requires authentication.
Add an optional initialAccessToken (RFC 7591 section 3.1), sent as a Bearer
credential on the registration POST. Brings TS to parity with Python, which
authenticates the registration request via its client auth strategy.
- Part of the dynamic-client-registration spec (ECO-44).

## 0.9.1-keycardai-oauth (2026-06-11)


- fix(oauth): reject empty client_id/client_secret at ClientSecret construction (#72)
- ClientSecret validated the type of client_id/client_secret but accepted empty
strings on all three construction shapes (two-arg, tuple, multi-zone dict).
Python rejects empty credentials at construction; this brings TypeScript to
parity so a misconfigured credential fails fast rather than producing a token
request the authorization server will reject.
- Part of the client-secret spec construction-validation row (ECO-38).

## 0.9.0-keycardai-oauth (2026-06-11)


- feat(oauth)!: enforce the full RFC 9068 required-claim set in the JWT verifier (#70)
- The verifier now requires iss, sub, aud, exp, iat, and client_id on every
access token, per RFC 9068 section 2.2. Previously only iss, exp, and
client_id were required, and aud was validated only when audiences were
configured. aud is now always required to be present; the audiences option
continues to control which aud values are accepted.
- Aligns the required-claim set with the Python verifier (jwt-signing-and-verification spec, ECO-36).

## 0.8.5-keycardai-oauth (2026-06-09)


- fix(oauth): typed JWKS errors + align discovery malformed-doc code to invalid_response (#67)
- JWKSOAuthKeyring threw plain Error; it now throws a JWKSError subclass (JWKSDiscoveryError / JWKSUriValidationError / JWKSFetchError / JWKSKeyNotFoundError), exported from the package root, mirroring Python's taxonomy. Discovery now raises invalid_response (was invalid_metadata) for a malformed metadata document, matching Python; issuer_mismatch unchanged.
- Closes the TS side of the jwks-caching error-taxonomy row (ECO-35) and the authorization-server-discovery malformed-doc row (ECO-32). Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## 0.8.4-keycardai-oauth (2026-06-09)


- fix(oauth): bound the JWKS key cache (evict oldest on overflow) (#66)
- JWKSOAuthKeyring's key cache was unbounded, so a long-lived verifier resolving keys across many (issuer, kid) pairs could grow without limit. It now evicts the oldest-inserted entry once the cache exceeds keyCacheMaxEntries (default 256, configurable).
- Companion to python-sdk #145; matches the ECO-35 contract that the key cache is bounded with partial eviction (exact order implementation-defined).
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## 0.8.3-keycardai-oauth (2026-06-09)


- fix(oauth): name the authorization-server URL "issuer" consistently (#64)
- Rename the positional issuerUrl parameter to issuer across @keycardai/oauth so the authorization-server URL has one name everywhere. fetchAuthorizationServerMetadata already used issuer; the TokenExchangeClient constructor, registerClient, exchangeAuthorizationCode, and authenticate used issuerUrl.
- The parameters are positional, so this is a source-compatible rename with no call-site changes and no deprecated alias needed.
- Part of the SDK parity effort (PHILOSOPHY.md #5). Python uses issuer after ECO-30. Tracked by ECO-33.
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## 0.8.2-keycardai-oauth (2026-06-02)


- fix(oauth): throw typed errors from authorization server discovery (#62)
- * fix(oauth): throw typed errors from authorization server discovery
- Discovery threw plain Error for non-2xx and issuer mismatch, and let ZodError
escape on a malformed body, even though the SDK ships a typed error hierarchy.
Callers could not branch on error type.
- - non-2xx -> HTTPError
- malformed JSON / invalid or issuer-less metadata -> OAuthError("invalid_metadata")
- issuer mismatch -> OAuthError("issuer_mismatch")
- Aligns TS error semantics with the Python SDK typed taxonomy.
- Closes ECO-28.
- * fix(oauth): ignore trailing slash in discovery issuer comparison
- Matches the Python SDK, which normalizes the trailing slash before comparing.
Without this the same metadata document could be accepted by one SDK and
rejected by the other.

## 0.8.1-keycardai-oauth (2026-06-02)


- fix(oauth): type grant_types_supported and response_types_supported in discovery metadata (#58)
- These two standard RFC 8414 fields were returned via schema passthrough but
untyped, so callers got no static types for them. The Python SDK types both.
Adds them as optional string arrays.
- Closes ECO-29.

## 0.8.0-keycardai-oauth (2026-05-19)


- feat(oauth): add RFC 8707 resource indicator support to authenticate and exchangeAuthorizationCode (#52)
- * feat(oauth): export pkce authenticate and helpers from main index
- * feat(oauth): add RFC 8707 resource indicator support to authenticate and exchangeAuthorizationCode

## 0.7.0-keycardai-oauth (2026-05-19)


- feat(oauth): export pkce authenticate and helpers from main index (#50)

## 0.6.0-keycardai-oauth (2026-05-06)


- feat(oauth): add PKCE primitives and authenticate() flow (ACC-258) (#22)
- * feat(oauth): add PKCE primitives and authenticate() flow (ACC-258)
- Adds RFC 7636 PKCE support under the @keycardai/oauth/pkce subpath,
closing the TS parity gap with Python keycardai.oauth.pkce. One module,
one import path, Python-equivalent surface.
- Primitives (runtime-agnostic, Web Crypto):
- generateCodeVerifier(): 32 random bytes, base64url-encoded (43 chars)
- generateCodeChallenge(verifier, method): SHA-256 + base64url for S256;
  plain returns the verifier unchanged. RFC 7636 Appendix B test vector
  passes.
- generatePkcePair(): convenience wrapper returning both.
- exchangeAuthorizationCode(issuerUrl, code, options): discovers
  token_endpoint via AS metadata, POSTs authorization_code grant with
  code_verifier. Same inline error-handling pattern as registration.ts.
- authenticate() (Node.js only):
- Full browser-launch + loopback-callback flow. Uses dynamic imports of
  node:http and node:child_process inside the function body, so the
  module can be imported safely in any runtime; Workers only fail when
  authenticate() is actually called.
- Opens the AS authorization URL in the users default browser via
  child_process.exec (no new npm deps; platform-aware open/xdg-open/start).
- Starts a local HTTP server on localhost:port, waits for the auth-code
  redirect, exchanges the code, returns TokenResponse.
- Tests: 9 new in pkce.test.ts (86 oauth total). RFC vector, verifier
format, pair consistency, plain method, exchange happy path/error/missing
endpoint/Basic auth header, authenticate() happy path and timeout.
- * fix(oauth): add @types/node dev dep for authenticate() dynamic imports
- node:http and node:child_process are dynamically imported inside
authenticate(), but TypeScript still needs type declarations to
compile the function body. @types/node as a devDependency fixes the
build without affecting consumers or the runtime-agnostic contract
of @keycardai/oauth.
- * refactor(oauth): fix async-executor anti-pattern in waitForCode
- Pull the await import("node:http") out of the new Promise() constructor
into the outer async function body. If the dynamic import throws, the
rejection now propagates through the async function rather than escaping
an async Promise executor and becoming an unhandled rejection.
- Also increase the loopback-server startup delay in the authenticate()
test from 80ms to 250ms to reduce ECONNREFUSED flake risk on loaded CI
machines.
- * fix(oauth): replace exec with execFile in openBrowser to prevent shell injection
- exec() interpolates the URL into a shell string, making it vulnerable
to command injection if the authorization URL contains shell
metacharacters. execFile() passes the URL as a distinct argument
without invoking a shell.
- On Windows, start is a cmd.exe built-in rather than a standalone
executable, so execFile("cmd", ["/c", "start", "", url]) is used
instead of execFile("start", ...).

## 0.15.0-keycardai-oauth (2026-06-12)


- feat(oauth): default token_type to Bearer, parse id_token, add buildAuthorizeUrl
- Token responses now default token_type to Bearer when the server omits
the field (the RFC 6750 scheme name) and parse an optional id_token into
TokenResponse.idToken. The authorization-code exchange reuses the shared
token-response deserializer.
- New buildAuthorizeUrl(authorizationEndpoint, params) builds an
RFC 6749 section 4.1.1 + RFC 7636 authorize URL for callers that manage
the redirect themselves; authenticate now uses it internally.

## 0.14.0-keycardai-oauth (2026-06-12)


- feat(oauth): add ClientCredentialsClient
- Adds an RFC 6749 section 4.4 client credentials grant client.
ClientCredentialsClient takes the issuer and a static client id/secret
or an ApplicationCredential (with per-call zoneId resolution), lazily
discovers the token endpoint, and parses RFC 6749 error responses into
OAuthError. The token-response deserializer is now exported from the
token-exchange module and shared. ECO-43.

## 0.13.0-keycardai-oauth (2026-06-12)


- feat(oauth)!: add CSRF state to authenticate and align PKCE defaults
- The high-level authenticate flow now generates a random state value,
sends it on the authorization URL, and rejects redirects whose state
does not match (RFC 6749 section 10.12). An openBrowser option allows
supplying a custom launcher for the authorization URL.
- Defaults aligned with the Python SDK: loopback port 8765 (was 8080),
callback timeout 300s (was 60s), and code verifier length 128 (was 43).
generateCodeVerifier and generatePkcePair accept an explicit verifier
length within the RFC 7636 43-128 range.
- BREAKING CHANGE: the default loopback port is now 8765; clients whose
registered redirect URI pins http://localhost:8080/callback must pass
port: 8080 explicitly. Redirects without a matching state are rejected.

## 0.12.0-keycardai-oauth (2026-06-12)


- feat(oauth)!: WebIdentity signs the registered clientId as iss/sub and requires the token endpoint for aud
- Keycard svc-sts validates a private_key_jwt assertion by looking up the client
by `sub` (the registered application-credential identifier) and requires `aud`
to be the token endpoint URL (RFC 7523). WebIdentity now:
- takes a `clientId` (the registered credential identifier) and signs it as the
  assertion `iss`/`sub`; an explicit `resource_client_id` in the exchange
  authInfo still overrides. The prior fallback to the local serverName/key id
  is removed (it is not the registered client id).
- requires the token endpoint for `aud`, with no fallback to `iss` (a
  self-referential `aud` is rejected by the authorization server).
- TokenExchangeClient exposes `getTokenEndpoint()` so a caller can resolve the
discovered token endpoint to build the assertion before exchanging.
- Resolves the issuer/audience-resolution row of the web-identity spec (ECO-39).

## 0.11.0-keycardai-oauth (2026-06-11)


- feat(oauth): default WebIdentity key storage to ./server_keys with ./mcp_keys fallback (#76)
- WebIdentity defaulted its key-storage directory to ./mcp_keys. Default to
./server_keys instead (a generic server-identity credential, not MCP-specific),
matching the Python default. When storageDir is omitted, fall back to ./mcp_keys
if it exists and ./server_keys does not, so an existing deployment keeps its keys
after upgrade. An explicit storageDir is unaffected.
- Part of the web-identity spec default-storage-directory row (ECO-39).

## 0.10.0-keycardai-oauth (2026-06-11)


- feat(oauth): add registration-request auth (initial access token) to registerClient (#74)
- registerClient sent no Authorization header, so it could not register against
an authorization server whose registration endpoint requires authentication.
Add an optional initialAccessToken (RFC 7591 section 3.1), sent as a Bearer
credential on the registration POST. Brings TS to parity with Python, which
authenticates the registration request via its client auth strategy.
- Part of the dynamic-client-registration spec (ECO-44).

## 0.9.1-keycardai-oauth (2026-06-11)


- fix(oauth): reject empty client_id/client_secret at ClientSecret construction (#72)
- ClientSecret validated the type of client_id/client_secret but accepted empty
strings on all three construction shapes (two-arg, tuple, multi-zone dict).
Python rejects empty credentials at construction; this brings TypeScript to
parity so a misconfigured credential fails fast rather than producing a token
request the authorization server will reject.
- Part of the client-secret spec construction-validation row (ECO-38).

## 0.9.0-keycardai-oauth (2026-06-11)


- feat(oauth)!: enforce the full RFC 9068 required-claim set in the JWT verifier (#70)
- The verifier now requires iss, sub, aud, exp, iat, and client_id on every
access token, per RFC 9068 section 2.2. Previously only iss, exp, and
client_id were required, and aud was validated only when audiences were
configured. aud is now always required to be present; the audiences option
continues to control which aud values are accepted.
- Aligns the required-claim set with the Python verifier (jwt-signing-and-verification spec, ECO-36).

## 0.8.5-keycardai-oauth (2026-06-09)


- fix(oauth): typed JWKS errors + align discovery malformed-doc code to invalid_response (#67)
- JWKSOAuthKeyring threw plain Error; it now throws a JWKSError subclass (JWKSDiscoveryError / JWKSUriValidationError / JWKSFetchError / JWKSKeyNotFoundError), exported from the package root, mirroring Python's taxonomy. Discovery now raises invalid_response (was invalid_metadata) for a malformed metadata document, matching Python; issuer_mismatch unchanged.
- Closes the TS side of the jwks-caching error-taxonomy row (ECO-35) and the authorization-server-discovery malformed-doc row (ECO-32). Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## 0.8.4-keycardai-oauth (2026-06-09)


- fix(oauth): bound the JWKS key cache (evict oldest on overflow) (#66)
- JWKSOAuthKeyring's key cache was unbounded, so a long-lived verifier resolving keys across many (issuer, kid) pairs could grow without limit. It now evicts the oldest-inserted entry once the cache exceeds keyCacheMaxEntries (default 256, configurable).
- Companion to python-sdk #145; matches the ECO-35 contract that the key cache is bounded with partial eviction (exact order implementation-defined).
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## 0.8.3-keycardai-oauth (2026-06-09)


- fix(oauth): name the authorization-server URL "issuer" consistently (#64)
- Rename the positional issuerUrl parameter to issuer across @keycardai/oauth so the authorization-server URL has one name everywhere. fetchAuthorizationServerMetadata already used issuer; the TokenExchangeClient constructor, registerClient, exchangeAuthorizationCode, and authenticate used issuerUrl.
- The parameters are positional, so this is a source-compatible rename with no call-site changes and no deprecated alias needed.
- Part of the SDK parity effort (PHILOSOPHY.md #5). Python uses issuer after ECO-30. Tracked by ECO-33.
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## 0.8.2-keycardai-oauth (2026-06-02)


- fix(oauth): throw typed errors from authorization server discovery (#62)
- * fix(oauth): throw typed errors from authorization server discovery
- Discovery threw plain Error for non-2xx and issuer mismatch, and let ZodError
escape on a malformed body, even though the SDK ships a typed error hierarchy.
Callers could not branch on error type.
- - non-2xx -> HTTPError
- malformed JSON / invalid or issuer-less metadata -> OAuthError("invalid_metadata")
- issuer mismatch -> OAuthError("issuer_mismatch")
- Aligns TS error semantics with the Python SDK typed taxonomy.
- Closes ECO-28.
- * fix(oauth): ignore trailing slash in discovery issuer comparison
- Matches the Python SDK, which normalizes the trailing slash before comparing.
Without this the same metadata document could be accepted by one SDK and
rejected by the other.

## 0.8.1-keycardai-oauth (2026-06-02)


- fix(oauth): type grant_types_supported and response_types_supported in discovery metadata (#58)
- These two standard RFC 8414 fields were returned via schema passthrough but
untyped, so callers got no static types for them. The Python SDK types both.
Adds them as optional string arrays.
- Closes ECO-29.

## 0.8.0-keycardai-oauth (2026-05-19)


- feat(oauth): add RFC 8707 resource indicator support to authenticate and exchangeAuthorizationCode (#52)
- * feat(oauth): export pkce authenticate and helpers from main index
- * feat(oauth): add RFC 8707 resource indicator support to authenticate and exchangeAuthorizationCode

## 0.7.0-keycardai-oauth (2026-05-19)


- feat(oauth): export pkce authenticate and helpers from main index (#50)

## 0.6.0-keycardai-oauth (2026-05-06)


- feat(oauth): add PKCE primitives and authenticate() flow (ACC-258) (#22)
- * feat(oauth): add PKCE primitives and authenticate() flow (ACC-258)
- Adds RFC 7636 PKCE support under the @keycardai/oauth/pkce subpath,
closing the TS parity gap with Python keycardai.oauth.pkce. One module,
one import path, Python-equivalent surface.
- Primitives (runtime-agnostic, Web Crypto):
- generateCodeVerifier(): 32 random bytes, base64url-encoded (43 chars)
- generateCodeChallenge(verifier, method): SHA-256 + base64url for S256;
  plain returns the verifier unchanged. RFC 7636 Appendix B test vector
  passes.
- generatePkcePair(): convenience wrapper returning both.
- exchangeAuthorizationCode(issuerUrl, code, options): discovers
  token_endpoint via AS metadata, POSTs authorization_code grant with
  code_verifier. Same inline error-handling pattern as registration.ts.
- authenticate() (Node.js only):
- Full browser-launch + loopback-callback flow. Uses dynamic imports of
  node:http and node:child_process inside the function body, so the
  module can be imported safely in any runtime; Workers only fail when
  authenticate() is actually called.
- Opens the AS authorization URL in the users default browser via
  child_process.exec (no new npm deps; platform-aware open/xdg-open/start).
- Starts a local HTTP server on localhost:port, waits for the auth-code
  redirect, exchanges the code, returns TokenResponse.
- Tests: 9 new in pkce.test.ts (86 oauth total). RFC vector, verifier
format, pair consistency, plain method, exchange happy path/error/missing
endpoint/Basic auth header, authenticate() happy path and timeout.
- * fix(oauth): add @types/node dev dep for authenticate() dynamic imports
- node:http and node:child_process are dynamically imported inside
authenticate(), but TypeScript still needs type declarations to
compile the function body. @types/node as a devDependency fixes the
build without affecting consumers or the runtime-agnostic contract
of @keycardai/oauth.
- * refactor(oauth): fix async-executor anti-pattern in waitForCode
- Pull the await import("node:http") out of the new Promise() constructor
into the outer async function body. If the dynamic import throws, the
rejection now propagates through the async function rather than escaping
an async Promise executor and becoming an unhandled rejection.
- Also increase the loopback-server startup delay in the authenticate()
test from 80ms to 250ms to reduce ECONNREFUSED flake risk on loaded CI
machines.
- * fix(oauth): replace exec with execFile in openBrowser to prevent shell injection
- exec() interpolates the URL into a shell string, making it vulnerable
to command injection if the authorization URL contains shell
metacharacters. execFile() passes the URL as a distinct argument
without invoking a shell.
- On Windows, start is a cmd.exe built-in rather than a standalone
executable, so execFile("cmd", ["/c", "start", "", url]) is used
instead of execFile("start", ...).

## 0.5.0-keycardai-oauth (2026-05-05)


- fix(oauth): address PR #20 review feedback on registerClient
- - additionalMetadata now serialized first in serializeRequest so named
  fields (clientName, grantTypes, etc.) always take precedence. Previously
  additionalMetadata was spread last and could silently override typed
  fields — kamil flagged this as a blocker.
- - response.json() on the success path wrapped in try/catch. If the AS
  returns a non-JSON 2xx body, the previous code let the parse error
  propagate with no context; now throws "not valid JSON" explicitly.
- - RegisterClientOptions gains a timeoutMs field. Resolves to
  AbortSignal.timeout(ms) when no signal is already provided, consistent
  with JWKSOAuthKeyring and fetchAuthorizationServerMetadata patterns.
- Tests: named-field precedence over additionalMetadata + AbortSignal
propagation, 81 oauth passing.
- refactor(oauth): inline readJsonBody per fresh-eyes review
- Drop the readJsonBody helper. Inline body-reading at both call sites,
matching the pattern in tokenExchange.ts.
- On the error path (non-2xx): inline try/catch returning null on parse
failure, then check for RFC 6749 error fields. Same shape as the error
branch in exchangeToken.
- On the success path: read JSON directly and throw a precise error
("not a valid JSON object") rather than falling into the "missing
client_id" branch, which was misleading when the real failure was a
parse error.
- Update tests:
- Happy path: drop wire-body assertions (method, headers, body fields).
  Those test serializeRequest internals; the contract is what the caller
  receives. Assert clientName and raw instead.
- additionalMetadata: drop wire-body assertion; instead assert that
  vendor fields are surfaced in raw, which is the documented contract
  for the escape hatch.
- Add raw assertion to the happy path, since raw is the primary
  justification for the field and had no test coverage.
- feat(oauth): add registerClient for RFC 7591 dynamic client registration
- ACC-257. Closes the matrix-row gap between Python and TypeScript on
dynamic client registration. Mirrors the Python AsyncClient.register_client
signature.
- Public surface in @keycardai/oauth/registration:
- - registerClient(issuerUrl, request, options?) async function. Discovers
  registration_endpoint from the AS metadata, POSTs the request as JSON,
  returns the issued client credentials. Throws OAuthError on RFC 6749
  error responses, plain Error on missing registration_endpoint or
  non-OAuth HTTP failures.
- ClientRegistrationRequest interface: typed RFC 7591 §2 client metadata.
  additionalMetadata bag for vendor extensions.
- ClientRegistrationResponse interface: typed RFC 7591 §3.2.1 fields,
  plus a raw escape hatch holding the full response body for AS-specific
  extensions.
- Independent of the package restructure (ACC-194/193/192). Touches only
@keycardai/oauth.
- Tests: 6 new in registration.test.ts (happy path, missing
registration_endpoint, OAuth error, non-OAuth HTTP failure, missing
client_id, additionalMetadata pass-through). Mocks fetch directly.
- 41 oauth tests, 61 mcp tests, 31 cloudflare tests passing across the
workspace.

## 0.4.1-keycardai-oauth (2026-05-05)


- fix(oauth): map server barrel in typesVersions for node moduleResolution (ACC-269)
- The typesVersions glob "*" maps "server" to "./dist/esm/server" —
TypeScript then looks for "./dist/esm/server.d.ts" (does not exist)
when the actual types live at "./dist/esm/server/index.d.ts". This
caused @keycardai/express to work around the issue by importing from
specific file paths (@keycardai/oauth/server/tokenVerifier etc.)
rather than the barrel.
- Add explicit entries so "server" and "server/*" resolve correctly
under any moduleResolution setting, including the legacy "node" mode
used in CJS builds.

## 0.4.0-keycardai-oauth (2026-05-01)


- feat(oauth): pass error context through AccessContext.access()
- ResourceAccessError now accepts an options bag with resource, errorType
('global_error' | 'resource_error' | 'missing_token'), availableResources,
and errorDetails. AccessContext.access() populates them at the three throw
sites so middleware can surface which resource failed and why.
- Also rename getResourceErrors -> getResourceError. The plural method name
with a singular return shape was misleading.
- ErrorDetail moves to errors.ts (re-exported from server/accessContext for
API stability) so the rich ResourceAccessError can reference it without an
import cycle.
- Mirrors python keycardai-oauth, whose ResourceAccessError already accepts
these args. Companion python-sdk PR follows to wire up the call sites
there too.
- Addresses review feedback on PR #19 from @jerriclynsjohn.
- feat(oauth): add JWKSOAuthKeyring.clear() and bring back TokenVerifier.clearCache()
- Closes the small parity gap with Python keycardai.oauth where
TokenVerifier.clear_cache() flushes the underlying JWKS key cache.
Operational hook for post-rotation flushes.
- JWKSOAuthKeyring.clear() drops cached keys, JWKS URI discoveries, and
inflight resolutions in one call. Targeted invalidate(issuer, kid) is
still the right tool when the rotation is scoped.
- TokenVerifier.clearCache() delegates to the keyring via duck typing
(checks for an optional clear() method). The OAuthKeyring interface
stays minimal at one method (key); custom implementers opt in by
exposing clear().
- Replaces the implementation-asserting cache test the fresh-eyes
review correctly flagged. The new test asserts the contract
(keyring.clear was invoked after clearCache; no-op when the keyring
does not expose clear).
- refactor(oauth): collapse TokenVerifier internals per fresh-eyes review
- Drop the per-zone JWTVerifier cache, the DEFAULT_ZONE_KEY constant, the
REQUIRED_AUDIENCE_MISSING symbol sentinel, the #getVerifier and
#resolveAudience helpers, and the public clearCache() method.
JWTVerifier construction is cheap (a handful of Set literals); the
keyring already caches JWKS lookups, which is the only cache that
affects request latency. Inline the audience resolution and verifier
construction directly in #verify. Net: 60 fewer lines, no public
behavior change.
- Also removes the test that asserted the cache existed by checking
keyring.key was called twice. That was an implementation-asserting
test, not a contract test.
- Drop the silent clientId = "" fallback in toAccessToken. JWTVerifier
already rejects tokens missing client_id (jwt/verifier.ts:115), so the
fallback was dead-defensive code that pretended to handle a state
upstream forbids.
- Add JSDoc to buildSubstituteUserToken explicitly framing it as the
Keycard vendor assertion (validated by URN at the AS, not signature)
rather than a JWT builder. Sits next to JWTSigner in jwt/, so the
distinction needs to be loud.
- Add JSDoc on TokenVerifierOptions.audience documenting the
fail-closed behavior when a zoneId has no entry in the per-zone dict.
- feat(oauth)!: add server primitives (AccessContext, TokenVerifier, ClientSecret, impersonate)
- ACC-194 foundation slice. Expands @keycardai/oauth with the server-tier
primitives the future @keycardai/express depends on. Closes the TS-side
foundation under impersonation, multi-zone, and route-level auth gating.
- New surface in @keycardai/oauth/server:
- - AccessContext: non-throwing per-resource token container with
  partial-error tracking (success / partial_error / error). Lifted from
  @keycardai/mcp/server/auth/provider; mcp re-exports it for backward
  compat so consumer imports stay valid.
- AccessToken: typed verified-token model returned by TokenVerifier
  (token, clientId, scopes, expiresAt?, resource?).
- TokenVerifier: composes JWTVerifier; adds JWKS discovery, multi-zone
  issuer/audience routing (enableMultiZone, verifyTokenForZone),
  required-scope validation. Returns AccessToken | null. Per-zone
  audience dict fails closed when a zoneId has no matching entry.
- ClientSecret: credential provider supporting (clientId, clientSecret),
  tuple [id, secret], or zone-keyed Record<zoneId, [id, secret]>. Lifted
  from mcp; mcp re-exports it.
- New on TokenExchangeClient:
- - impersonate({ userIdentifier, resource, scope?, zoneId? }): RFC 8693
  substitute-user exchange via the
  urn:keycard:params:oauth:token-type:substitute-user URN.
- credential constructor option accepts an ApplicationCredential. When
  set, takes precedence over static clientId/clientSecret.
- exchangeToken accepts an optional { zoneId } second arg for per-zone
  Basic auth resolution.
- TokenType const exposes ACCESS_TOKEN and SUBSTITUTE_USER URNs.
- Other:
- - buildSubstituteUserToken(identifier) helper at
  @keycardai/oauth/jwt/substituteUser.
- ApplicationCredential interface widens additively: getAuth(zoneId?)
  and optional zoneId on prepareTokenExchangeRequest options. All four
  existing implementers (cloudflare WorkersClientSecret,
  WorkersWebIdentity; mcp ClientSecret, WebIdentity, EKSWorkloadIdentity)
  satisfy the new contract without changes.
- ResourceAccessError, AuthProviderConfigurationError lifted into
  @keycardai/oauth/errors. mcp re-exports.
- New subpath exports: ./server, ./server/{accessContext,accessToken,
  tokenVerifier,clientSecret}, ./jwt/substituteUser. Bumps oauth to 0.4.0.
- Tests:
- - oauth: +33 tests across accessContext, substituteUser, clientSecret,
  tokenVerifier, tokenExchange.impersonate. 68 passing.
- mcp: 61 unchanged tests pass against the lifted classes (load-bearing
  backward-compat check).
- cloudflare: 31 tests pass.
- Out of scope for this PR (deferred):
- - WebIdentity / EKSWorkloadIdentity stay in mcp; filesystem deps,
  not load-bearing for the matrix-row flips here.
- exchangeTokensForResources orchestrator: not needed until
  @keycardai/express.
- registerClient (RFC 7591): standalone PR.
- PKCE generation: separate ticket.

## 0.3.0-keycardai-oauth (2026-04-22)


- fix(oauth): drop Python-parity reference from audience comment
- Per review feedback — the comment should explain the behavior to a
reader of this code, not reference the porting history.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- feat(oauth): bind JWTVerifier to configured issuer, add audience and alg checks
- The current JWTVerifier resolves the signing key from the token's own `iss`
claim with no allowlist, so any attacker who controls an OAuth-discoverable
host can forge a JWT that passes verification. This is the load-bearing
fix for the SDK-side auth bypass tracked in ACC-149.
- New `JWTVerifierOptions` mirrors the pattern used in @keycardai/python-sdk's
TokenVerifier:
- - `issuers` (required) — exact-match allowlist applied BEFORE any keyring
  lookup, so a forged `iss` cannot trigger OAuth discovery against an
  attacker-controlled URL
- `audiences` (optional) — when set, the token's `aud` must be present and
  contain a matching value; missing `aud` fails closed
- `algorithms` (default `["RS256"]`) — rejects `alg: "none"` and anything
  outside the allowlist before signature verification
- `clockSkewSec` (default 0) — applied to both `exp` and `nbf` checks
- Required claims (RFC 9068 § 2.2): tokens missing `iss`, `exp`, or
`client_id` are rejected.
- Verification order is now: alg → iss → required claims → time → audience
→ signature. Every cheap policy check runs before the keyring is consulted,
so an invalid token cannot force a network round-trip.
- Breaking change for any direct `new JWTVerifier(keyring)` caller — add
`{ issuers: "https://your-zone.keycard.cloud" }`.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>

## 0.2.0-keycardai-oauth (2026-03-31)


- test(oauth): add JWKSOAuthKeyring caching tests
- 16 tests covering cache hits, TTL expiration, concurrency dedup,
SSRF origin validation, invalidation, error recovery, fetch timeouts,
and backward compatibility.
- feat(oauth): add two-level JWKS caching to JWKSOAuthKeyring
- Add in-memory TTL caches for discovery (issuer -> jwks_uri, 1h default)
and keys (issuer::kid -> CryptoKey, 5min default) with Promise-based
concurrency dedup and SSRF origin validation.
- Closes #4
