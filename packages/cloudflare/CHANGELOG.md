## 0.8.3-keycardai-cloudflare (2026-12-17)

- Released for the dependency bump: `@keycardai/oauth` to `^0.47.0`.

## 0.8.2-keycardai-cloudflare (2026-12-16)

## 0.8.1-keycardai-cloudflare (2026-12-15)

## 0.8.0-keycardai-cloudflare (2026-12-10)
- feat(cloudflare): configure bearer signature algorithms (#536)

## 0.7.3-keycardai-cloudflare (2026-12-09)

- Released for the dependency bump: `@keycardai/oauth` to `^0.46.0`.

## 0.7.2-keycardai-cloudflare (2026-12-08)

- Released for the dependency bump: `@keycardai/oauth` to `^0.45.0`.

## 0.7.1-keycardai-cloudflare (2026-12-03)

- Released for the dependency bump: `@keycardai/oauth` to `^0.44.1`.

## 0.7.0-keycardai-cloudflare (2026-11-26)


- feat(cloudflare): token introspection in the bearer middleware (#470)
- Passes introspect and the owning Application's credential to the bearer middleware per cloudflare-workers spec-version 2 and bearer-token-verification-middleware spec-version 8 (spec#101, ID-882).

## 0.6.1-keycardai-cloudflare (2026-11-26)


- refactor(cloudflare): resolve the credential through oauth credential discovery (SDK-6) (#450)
- * refactor(cloudflare): resolve credentials through @keycardai/oauth discovery (SDK-6)
- Refs SDK-6
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * refactor(cloudflare): re-export CredentialDiscoveryError
- * refactor(cloudflare): preserve the public credential API
- * refactor(cloudflare): preserve credential resolution behavior
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.6.0-keycardai-cloudflare (2026-11-26)

## 0.5.2-keycardai-cloudflare (2026-11-26)


- fix(cloudflare): sign Workers client assertions as the client and add client authentication (SDK-112, SDK-132) (#434)
- * fix(cloudflare): sign Workers client assertions as the client and add client authentication (SDK-112, SDK-132)
- * fix(cloudflare): treat an empty Workers client ID as missing
- * docs(cloudflare): document Workers token exchange identity
- * fix(cloudflare): redact printed Workers client authentication
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.5.1-keycardai-cloudflare (2026-11-25)

## 0.5.0-keycardai-cloudflare (2026-11-25)

## 0.4.5-keycardai-cloudflare (2026-11-24)


- fix(cloudflare): accept a URN resource that matches a configured audience in verifyBearerToken (#378)
- A URN aud parses as a URL with origin "null", so the origin comparison rejected every token for it. An http(s) resource is still compared by origin; any other resource must exactly match one of the configured audiences.
- Refs SDK-36
- Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.4.4-keycardai-cloudflare (2026-11-06)


- fix(cloudflare): time out the authorization server metadata request after 10 seconds by default (#323)
- handleAuthorizationServerMetadata fetched the issuer's metadata with no timeout. It now passes AbortSignal.timeout(options.timeoutMs ?? 10_000) and answers 502 when the fetch throws, so a stalled zone cannot hold a Worker request forever. SDK-93.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.4.3-keycardai-cloudflare (2026-10-13)


- fix(cloudflare): publish a caret @keycardai/oauth range, workers-types v5, and the Worker example on current packages (SDK-10) (#234)
- @keycardai/cloudflare 0.4.2 depends on @keycardai/oauth exactly 0.24.1 (published before #224), so an app that also installs current oauth gets two copies and can't pass its TokenExchangeClient into IsolateSafeTokenCache. This release publishes "@keycardai/oauth": "^0.26.2". Also: @cloudflare/workers-types v5 in the package and the example (no source changes; ExecutionContext and ExportedHandler still exist), and the example moves to @keycardai/cloudflare ^0.4.3, @keycardai/oauth ^0.26.2, and @modelcontextprotocol/sdk ^1.25.0 with WebStandardStreamableHTTPServerTransport, since it no longer installed on main and its old transport call matched no MCP SDK release.

## 0.4.2-keycardai-cloudflare (2026-09-17)


- fix(cloudflare): warn once when verifyBearerToken runs without an audience (SDK-4) (#185)
- verifyBearerToken constructs its JWTVerifier per request, so the
missing-audience warning is gated by a module-level flag and fires at
most once per isolate. createKeycardWorker shares the path. No signature
change.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.4.1-keycardai-cloudflare (2026-09-16)


- fix(cloudflare): stop rewriting the proxied authorization_endpoint (SDK-3) (#180)
- handleAuthorizationServerMetadata set resource=<origin> on the upstream
authorization_endpoint, a shim for MCP clients on the 2025-03-26
authorization spec. The upstream document is now returned unmodified, per
keycard-sdk-spec oauth-metadata-endpoints spec-version 2.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.4.0-keycardai-cloudflare (2026-07-30)


- fix(cloudflare): JWKS error mapping, audiences passthrough, README compile fixes, PKCS#1 rejection (#128)
- * docs(cloudflare): fix README token exchange example to compile against the real API
- The example constructed IsolateSafeTokenCache({ zoneUrl, credential })
and called getToken(auth, resource), neither of which exists. The cache
takes a TokenExchangeClient plus an options bag, and getToken takes
(subject, subjectToken, resource) and returns a TokenResponse whose
accessToken is the upstream bearer token. Rewrite the snippet to match
the actual API, mirroring examples/cloudflare-worker.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * fix(cloudflare): return 401/503 (not blanket 401) for JWKS errors in verifyBearerToken
- verifyBearerToken caught every unexpected error and returned a generic
401, so a JWKS or discovery outage was misreported to clients as an
auth failure and the WWW-Authenticate challenge sent them into a
pointless re-authorization loop.
- Port the semantics of the mcp package's requireBearerAuth fix (#123):
- - JWKSKeyNotFoundError (forged token, or signing key rotated out of
  the JWKS) -> 401 invalid_token + WWW-Authenticate challenge so the
  client re-runs authorization.
- JWKSError / HTTPError / OAuthError (JWKS fetch, discovery, malformed
  metadata) -> 503 temporarily_unavailable with a small JSON body and
  no WWW-Authenticate, since this is a retryable server-side failure,
  not an auth failure.
- Genuinely unexpected errors are rethrown so they surface through the
  Worker's own error handling instead of masquerading as a 401. This is
  the Workers analog of the Express middleware's next(error).
- Re-export the JWKS error taxonomy from the package so callers can catch
the classes themselves, mirroring @keycardai/mcp.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * feat(cloudflare): expose audiences on createKeycardWorker options
- BearerAuthOptions.audiences existed but createKeycardWorker had no way
to set it, so wrapper users could not pin token audience validation and
any token from the trusted issuer was accepted regardless of which
resource it was minted for.
- Add audiences to KeycardWorkerOptions and pass it through to
verifyBearerToken. Document it in the README and the cloudflare-worker
example, binding it to the Worker's public URL (the resource identifier
registered in Keycard), matching how the go-sdk examples bind audiences.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * fix(cloudflare): always emit configured issuer in authorization_servers
- Remove the MCP protocol version 2025-03-26 shim that rewrote
authorization_servers to the resource's own base URL. PR #108 (ECO-100)
dropped this from @keycardai/mcp; the cloudflare copy of the shim
survived only here. The Worker does not implement authorization server
endpoints itself, so pointing 2025-03-26 clients at the base URL sends
them to endpoints that do not exist.
- The /.well-known/oauth-authorization-server proxy's resource= rewrite
of authorization_endpoint is a different, specified shim and stays.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * fix(cloudflare): reject PKCS#1 private keys with a clear conversion error
- WorkersWebIdentity stripped BEGIN RSA PRIVATE KEY headers but always
imported the DER as pkcs8, so a genuine PKCS#1 key (the OpenSSL 1.x
'openssl genrsa' default) failed deep inside crypto.subtle.importKey
with an opaque DataError. WebCrypto has no PKCS#1 import path and
converting the DER by hand is not worth a parser, so detect the PKCS#1
header up front and throw an error that tells the user to convert with
'openssl pkcs8 -topk8 -nocrypt'.
- Update the cloudflare-worker example README to generate the key with
'openssl genpkey', which emits PKCS#8 on every OpenSSL version, and
document the conversion for existing PKCS#1 keys.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * fix(cloudflare): refuse empty token-cache subjects, guard the doc pattern
- IsolateSafeTokenCache.getToken now throws on an empty subject: the
cache keys upstream tokens per user, and an empty subject folds every
caller into one entry, serving one user's upstream token to another.
The README and example replace the auth.subject! assertion with an
explicit 401 guard so copy-paste code cannot reach that state. Also
detects encrypted PKCS#8 keys with a clear decryption message and notes
the passphrase prompt in the PKCS#1 message.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Fable 5 <noreply@anthropic.com>

## 0.3.0-keycardai-cloudflare (2026-04-22)


- feat(cloudflare): require trusted issuer for bearer auth
- `verifyBearerToken` now requires `issuers` (and accepts optional
`audiences`) and forwards them to the underlying JWTVerifier. The worker
wrapper passes `env.KEYCARD_ISSUER` through automatically, so anyone using
`createKeycardWorker` keeps working without config changes.
- The module-level verifier cache is now keyed by the issuer/audience
config so different callers within the same isolate get isolated
verifiers instead of a shared permissive one.
- Breaking for callers that invoked `verifyBearerToken(req)` directly — add
`{ issuers: env.KEYCARD_ISSUER }`.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>

## 0.2.0-keycardai-cloudflare (2026-04-06)


- fix(cloudflare): address review nits
- - Remove dead `resource` variable in handleProtectedResourceMetadata
  (computed but never used — response already uses `baseUrl`)
- Fix audience check in verifyBearerToken to compare origin only,
  not full URL including path+query. A token scoped to
  https://example.com should validate for requests to any path
  on that origin.
- Co-Authored-By: Claude Opus 4.6 (1M context) <noreply@anthropic.com>
- feat(cloudflare): add @keycardai/cloudflare package for Workers auth
- - createKeycardWorker() high-level wrapper: CORS, metadata, bearer auth, delegation
- JWT verification via @keycardai/oauth keyring (JWKS discovery + caching)
- IsolateSafeTokenCache: per-user token cache with request deduplication
- WorkersClientSecret and WorkersWebIdentity credential modes
- Extract ApplicationCredential interface to @keycardai/oauth/credentials
  so @keycardai/mcp and @keycardai/cloudflare share a single source of truth
- Full example in examples/cloudflare-worker/
- 30 tests passing, builds clean, strict TypeScript
- Co-Authored-By: Claude Opus 4.6 (1M context) <noreply@anthropic.com>
