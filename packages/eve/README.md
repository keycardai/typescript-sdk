# @keycardai/eve

> Preview. Keycard auth for [eve](https://eve.dev) agents: a zone token verifier for a channel's auth walk, Keycard-backed connection auth, and interactive authorization over the zone's web flow.

Three adapters, each one plugging into an eve primitive instead of wrapping it:

| Adapter | eve primitive | What it does |
| --- | --- | --- |
| `keycardAuth()` | a channel's ordered `auth` array | Verifies a zone-issued bearer and projects the claims onto `SessionAuthContext`. |
| `Keycard.asSelf()`, `Keycard.onBehalfOf()`, `Keycard.impersonate()` | connection `auth` | Acquires a resource token at the tool-call boundary, for the app or for the turn's current user. |
| `Keycard.interactive()` | `defineInteractiveAuthorization` | Runs the zone's browser authorization flow and lets eve park the turn until the user consents. |

## Installation

```bash
pnpm add @keycardai/eve
```

`eve` is a peer dependency, pinned to `>=0.71.3 <0.80.0`: this package was
built and verified against eve `0.79.0`, and its typecheck and tests also pass
at the floor, `0.71.3`. eve is in public beta and ships releases most days, and
its connection and auth surfaces are still moving, so the range deliberately
stops at the next untested minor rather than tracking `^`. Widen it only after
re-running this package's tests against the newer eve.

The narrowness is the point rather than an oversight, and so is keeping the
range current: a consumer who runs a newer eve and installs this anyway —
`--legacy-peer-deps` — silently loses the check, and the incompatibilities
surface at build time instead. Two of them are what the 0.47 → 0.54 bump had to
fix: an `auth` key list that `displayName` is not in, and a `requireAuth`
options type with no `reason` field. The 0.54 → 0.71 bump moved non-interactive
connection auth from `principalType` to `credentialOwner`.

Upgrading an agent across eve 0.70 signs Slack users in once more: eve changed
the Slack principal to `slack:<install team>:<user>`, and this package keys
user-scoped tokens and grants by that principal, so the entries stored under the
old principal are no longer found. Nothing else about the integration moves
with the upgrade; the per-attempt callback
(`/eve/v1/connections/:name/callback/:attemptId/:token`) is unchanged.

eve itself declares `engines.node: ">=24"` and is ESM only. This package
imports eve for types only (`import type { ... } from "eve/connections"`), so
nothing here pulls eve into the runtime and the package builds and tests on
Node 22 as the rest of this repository's CI does. It ships an ESM build only,
because an eve app is ESM.

## 1. Verify the caller: `keycardAuth()`

```ts title="agent/channels/eve.ts"
import { eveChannel } from "eve/channels/eve";
import { localDev } from "eve/channels/auth";
import { keycardAuth } from "@keycardai/eve";

export default eveChannel({
  auth: [
    keycardAuth({
      zoneUrl: process.env.KEYCARD_ZONE_URL!,
      audience: "https://agent.example.com",
    }),
    localDev(),
  ],
});
```

Three outcomes, matching eve's ordered walk:

- No bearer, or a bearer this zone did not issue: returns `null`, so the next
  entry in the array still gets a turn.
- A bearer this zone issued that does not verify, has expired, or names another
  audience: throws with a `401` `Response`, which ends the walk. A broken
  Keycard credential is a rejection, not an invitation to fall through to
  something weaker.
- A verified bearer: returns `{ principalId, principalType, attributes, issuer,
  subject }`, and retains the raw token for a later on-behalf-of exchange.

The retained subject token stays out of durable state by default: it lives in a
process-local store keyed by the principal eve projects onto a connection, so
it never reaches the model, the session record, or the event stream. Pass
`retainSubjectToken: "attributes"` when connections run in a different process
from the request that authenticated the caller, which accepts a bearer token in
eve's session attributes in exchange for surviving restarts. Pass `"none"` for
zones whose connections only ever run `asSelf` or `impersonate`.

The verifier and its JWKS keyring are built once per `keycardAuth()` call and
cache discovery and signing keys, so a request pays no discovery round trip.

### Scopes a single tool requires

`keycardAuth({ requiredScopes })` gates the whole channel. For a scope only
one tool needs, check the inbound token inside the tool body with
`requireToolScopes` (or `missingToolScopes` for a non-throwing check). Both read
the `scope` attribute `keycardAuth` placed on `ctx.session.auth.current`, in
the space-delimited or the list form, and only from a Keycard principal: a
scope attribute set by another auth entry does not count, and a turn with no
Keycard principal is missing every scope.

```ts title="agent/tools/delete-invoice.ts"
import { requireToolScopes } from "@keycardai/eve";
import { defineTool } from "eve/tools";
import { z } from "zod";

export default defineTool({
  description: "Delete an invoice",
  inputSchema: z.object({ id: z.string() }),
  async execute({ id }, ctx) {
    requireToolScopes(ctx, ["invoices:delete"]);
    return deleteInvoice(id);
  },
});
```

`requireToolScopes` throws `InsufficientScopeError` from `@keycardai/oauth`,
which eve hands to the model as a failed tool call naming the missing scopes.
Pass `{ zoneUrl }` as a third argument to accept only principals from that
zone when more than one issuer authenticates the channel.

## 2. Acquire resource tokens: connection auth

```ts title="agent/connections/calendar.ts"
import { defineMcpClientConnection } from "eve/connections";
import { Keycard } from "@keycardai/eve";

export default defineMcpClientConnection({
  url: "https://calendar.example.com/mcp",
  description: "The signed-in user's calendar.",
  auth: Keycard.onBehalfOf({
    zoneUrl: process.env.KEYCARD_ZONE_URL!,
    resource: "https://calendar.example.com",
    requestScopes: ["calendar.read"],
    clientId: process.env.KEYCARD_CLIENT_ID!,
    clientSecret: process.env.KEYCARD_CLIENT_SECRET!,
  }),
});
```

- `Keycard.onBehalfOf()` is user-scoped, so eve resolves the principal from the
  active turn's `ctx.session.auth.current` and rejects with
  `reason: "principal_required"` when there is no authenticated user. It
  exchanges the subject token `keycardAuth()` verified for that same principal.
- `Keycard.asSelf()` is app-scoped and runs client credentials under the
  agent's own identity, so it works on schedules and subagent turns. It never
  performs an exchange, so nothing about a caller reaches the zone.
- `Keycard.impersonate({ userIdentifier })` uses the zone's substitute-user
  exchange for a user the agent holds no token for. A fixed identifier makes
  the connection app-scoped; a function receives the connection principal and
  makes it user-scoped. The function may be async, for an identifier that
  needs a lookup, such as a Slack user id resolved to an email.

Each factory declares eve 0.71's `credentialOwner` (`"app"` or `"user"`) for
the pattern it implements, which is how eve decides whether to cache the token
once per connection or once per connection principal. Interactive definitions
(below) keep eve's `principalType: "user"`.

Nothing falls back to the agent's authority. A user-pattern connection with no
user principal, a turn whose subject token was never retained, and an expired
subject token all fail, each with its own reason: `principal_required`,
`subject_token_unavailable`, and `subject_token_expired`. The last one is the
sign-in signal, decided by a decode-only expiry check, so an already dead token
never costs an exchange round trip.

When the zone refuses an impersonation exchange, the reason says what can be
done about it. `user_authorization_required` means the user has not authorized
the resource, so they run `keycard auth resource '<resource>' --zone <zone-id>`
once. It also covers a zone that requires consent for the Application:
impersonation needs the Application's consent set to `implicit`, and the
message tells an operator to change it. `unknown_user` means the zone has no
user for the identifier, so the user signs in to the zone once or
`userIdentifier` has to resolve to an identifier the zone knows. With a fixed
`userIdentifier` string, the person in the chat can't fix either refusal, so
the messages address the operator and the configured account. These refusals
are not retryable and their messages do not name the user. A network error or
HTTP `429` or `5xx` is retryable `acquisition_failed` regardless of the OAuth error
code. Other refusals, including policy denials, are non-retryable
`acquisition_failed`. Both carry the failure message.

Credentials go in as either `clientId` plus `clientSecret` (shorthand for a
client-secret credential) or `applicationCredential` (any
`ApplicationCredential`, including assertion-based workload credentials, whose
`clientAssertion`, `clientAssertionType`, and `clientId` are forwarded). Setting
both is a configuration error.

Every factory builds one warm zone client and reuses it, so tool calls do not
pay per-call discovery or client construction.

### A revoked token mid-call

`getToken` runs before a tool call, so a grant revoked while a tool is in
flight surfaces as a `401` inside `execute`. Map it to `ctx.requireAuth` so eve
evicts the rejected bearer and re-challenges instead of handing the model a
dead-token error:

```ts
import { requireAuthOnUnauthorized } from "@keycardai/eve";

if (!res.ok) requireAuthOnUnauthorized(res, ctx, calendarAuth);
```

## 3. Ask the user to sign in: `Keycard.interactive()`

```ts title="agent/connections/docs.ts"
import { defineMcpClientConnection } from "eve/connections";
import { Keycard } from "@keycardai/eve";

export default defineMcpClientConnection({
  url: "https://docs.example.com/mcp",
  description: "Documents the user has authorized.",
  auth: Keycard.interactive({
    zoneUrl: process.env.KEYCARD_ZONE_URL!,
    resource: "https://docs.example.com",
    requestScopes: ["documents.read"],
    connectionName: "Docs",
  }),
});
```

**Without an explicit or derived `clientId`, a client is registered per attempt.** eve mints a
fresh callback URL for every attempt
(`/eve/v1/connections/:name/callback/:attemptId/:token`) while
[RFC 9700][rfc9700] requires the authorization server to match `redirect_uri`
against the client's registered list by exact string comparison, so no client
registered ahead of time can name eve's callback. Leaving `clientId` unset
without a `WorkloadIdentity` credential registers a client per attempt instead
(RFC 7591), whose single redirect URI is
the callback that attempt will return to. Each client is public and PKCE-bound,
so nothing secret enters eve's durable resume state; if the server issues a
confidential client anyway, the attempt is abandoned rather than journaling a
secret. Per-attempt clients accumulate in the zone, and a stored grant on this
path pairs its refresh token with a public client id, so whoever can read a
durable grant store can refresh it with no secret.

### Signing users in as the agent's Application

With a `clientId` (or a `WorkloadIdentity` that supplies it) and
`clientSecret` or `applicationCredential`, the agent signs users in as its own
Keycard Application, a confidential client, through one stable callback URL
this package serves. Three pieces:

1. Mount the route from a channel file. `defineChannel` is eve runtime code,
   so this package exports the route object, not the channel:

   ```ts title="agent/channels/keycard.ts"
   import { defineChannel } from "eve/channels";
   import { keycardCallbackRoute } from "@keycardai/eve";

   export default defineChannel({ routes: [keycardCallbackRoute()] });
   ```

   The default path is `/keycard/callback`; pass `{ path }` to move it, and
   name the same value in `callbackPath` on every definition that uses it.

2. On the Application in your zone, add `<origin>/keycard/callback` to its
   redirect URIs (`protocols.oauth2.redirect_uris`). Redirect URIs match
   exactly, so a preview deployment whose URL is not registered keeps the
   per-attempt path: leave `clientId` and `applicationCredential` unset there.

3. Use a password credential of that Application: its identifier is the
   `clientId` and its secret the `clientSecret`. The Application's own
   `identifier` (`urn:app:...`) is not a client id and is rejected at
   `/authorize`.

   ```ts
   auth: Keycard.interactive({
     zoneUrl: process.env.KEYCARD_ZONE_URL!,
     resource: "https://docs.example.com",
     clientId: process.env.KEYCARD_CLIENT_ID!,
     clientSecret: process.env.KEYCARD_CLIENT_SECRET!,
   }),
   ```

   On Vercel, an Application whose only credential is a v2 token credential
   for the deployment's OIDC token needs no secret: pass a `WorkloadIdentity`
   built with that credential's public ID, and `Keycard.interactive` derives
   `clientId` from it and authenticates the redemption and every refresh with a
   fresh assertion. Passing an explicit `clientId` is optional and must match
   the credential's ID if set.

   ```ts
   import { getVercelOidcToken } from "@vercel/oidc";
   import { WorkloadIdentity } from "@keycardai/oauth/server";

   const zoneUrl = process.env.KEYCARD_ZONE_URL!;
   const clientId = process.env.KEYCARD_CLIENT_ID!; // the v2 token credential's public ID

   auth: Keycard.interactive({
     zoneUrl,
     resource: "https://docs.example.com",
     applicationCredential: new WorkloadIdentity(
       () => getVercelOidcToken({ audience: zoneUrl }),
       { clientId },
     ),
   }),
   ```

   The zone checks that a v2 credential's token has the credential's allowed
   audience as its only `aud`, which is the zone's issuer URL by default, so
   the token is minted with that audience. Use the credential's configured
   audience in its place if it has one.

On this path nothing is registered. `redirect_uri` is the attempt callback's
origin plus `callbackPath`, and `state` carries the attempt's eve callback URL
after the flow's random value, so the route can forward the zone's redirect
(`code` and `state`, or `error` and `error_description`) to that URL with a
`302`. The route forwards only to its own origin under
`/eve/v1/connections/<name>/callback/` and answers `400` otherwise; behind a
proxy that rewrites `Host` without forwarding it, pass `{ origin }` so the
check runs against the public origin eve's callback URLs carry. The code is
redeemed and every refresh runs as `clientId` with the secret or the
credential, and the stored grant records `clientId`, so a grant on this path
cannot be refreshed by a reader of a durable store that lacks the secret or
credential. Rejected at definition time: `clientSecret` without `clientId`,
`applicationCredential` and `clientSecret` together, an `applicationCredential`
other than `WorkloadIdentity` without `clientId`, an explicit `clientId` that
differs from a `WorkloadIdentity`'s `clientId`, and an `applicationCredential`
that cannot authenticate the client (a `WorkloadIdentity` without `clientId`,
or a credential with no client authentication).

[rfc9700]: https://datatracker.ietf.org/doc/html/rfc9700

The definition implements the same three-method form as eve's
`defineInteractiveAuthorization`, over `@keycardai/oauth`'s v3 web-app flow:

- `getToken` looks up the principal's stored grants and returns the access
  token of one whose resources cover this connection's `resource` and whose
  scopes cover `requestScopes`. Within 60 seconds of expiry, a grant holding a
  refresh token is refreshed first (see below). With no usable grant it throws
  `ConnectionAuthorizationRequiredError`, so eve emits
  `authorization.required`, runs `startAuthorization` in a durable step, and
  parks the turn on a framework-owned callback.
- `startAuthorization` registers this attempt's client (unless `clientId` is
  set or derived from `WorkloadIdentity`), calls `beginAuthorization` for the
  connection's resource list against
  eve's minted callback URL, and returns the challenge URL plus the `state`,
  PKCE verifier and client id as JSON resume state.
- `completeAuthorization` calls `completeAuthorization` with eve's callback
  params and the journaled resume state, redeeming as the client that attempt's
  authorization request ran as, and stores the resulting grant.

**Resume without authorization cannot yield a credential.** `getToken` is the
only path that returns a token, and it reads a store only
`completeAuthorization` writes. A denied, forged, or failed callback writes
nothing, so a resumed turn either finds a real grant or throws `Required` again
and parks. eve's own exactly-once settlement makes that terminal instead of a
loop: it settles each parked authorization once, and a `Required` thrown after
an authorization has settled ends the tool call. User denial is reported as
`ConnectionAuthorizationFailedError` with `reason: "access_denied"` and
`retryable: false`, so eve stops re-prompting.

### Grants: what is stored, and for how long

`completeAuthorization` stores a grant, not a bare token: the access token and
its expiry, the refresh token the zone returned, the client id the grant was
issued to, and the resources and scopes granted. Grants are keyed by the
principal, never by `connectionName`, which is display and error text only;
two `Keycard.interactive()` definitions in one process with the same
`connectionName` fail at definition time with
`AuthProviderConfigurationError`. Because a grant is matched on what it covers,
a connection listing the agent's other resources in `additionalResources`
yields one sign-in that serves every connection whose resource is in the list.

When a grant is within 60 seconds of expiry and holds a refresh token,
`getToken` posts `grant_type=refresh_token` to the zone as the grant's own
client (public, no secret; a per-attempt client registers with
`refresh_token` among its grant types), stores the rotated access and refresh
token pair, and returns the new access token without parking. A refresh the
zone refuses with `invalid_grant` or `insufficient_authorization` deletes the
grant and throws `Required`, so the turn parks for a fresh sign-in.
`invalid_client` does the same if the error is non-retryable and the grant's
client is not the configured `clientId`. If the error is non-retryable and
the grant belongs to the configured client, the grant is kept and the tool
call fails with a non-retryable acquisition error instead.
A transport failure, an HTTP 5xx without an OAuth error code, or an
`invalid_client` body on HTTP 429 or HTTP 5xx keeps the grant and fails the
tool call with `retryable: true`. A grant without a refresh token parks at expiry.

`evict` removes every grant of the principal that covers this connection's
resource, leaving grants for other resources in place.

### Requesting background access

Set `background: true` on `Keycard.interactive()` to add `offline_access` to
sign-in and require a covering background grant. Eve records background
approval only if the sign-in token response includes `offline_access` in
`scope`, regardless of refresh token presence. Without approval, the
callback ends with `background_access_not_granted` and leaves any stored
grant untouched. The tool call fails without asking for sign-in again.

A grant obtained with background access can serve foreground connections
when it covers their requests. A background sign-in that replaces a stored
grant requests both sets of resources and scopes. Successful refresh
preserves background approval. The background session begins at code
exchange; when the session ends and refresh is refused, Eve discards the
grant and parks for a fresh sign-in.

### Binding the sign-in to the user who asked: `expectedSubject`

A Slack or other chat principal is not a zone identity, and the sign-in link
eve posts can be completed by whoever opens it, in a browser that may already
be signed in to the zone as someone else. `expectedSubject` closes that gap.
It is a host function from eve's `ConnectionPrincipal` to the zone user that
principal must sign in as, meaning the `sub` the zone's UserInfo endpoint
returns for that user, or `undefined` when the deployment knows no zone user
for the principal:

```ts
import { Keycard } from "@keycardai/eve";
import type { ConnectionPrincipal } from "eve/connections";

// Your own mapping from the chat identity to the zone's user identifier, for
// example a directory lookup keyed by the Slack user id in the principal.
declare function zoneUserFor(principal: ConnectionPrincipal): Promise<string | undefined>;

Keycard.interactive({
  zoneUrl: process.env.KEYCARD_ZONE_URL!,
  resource: "https://docs.example.com",
  requestScopes: ["documents.read"],
  connectionName: "Docs",
  expectedSubject: zoneUserFor,
  prompt: "login",
});
```

With it set, the check runs twice around the browser flow and once on every
use:

- Before the link: `startAuthorization` resolves the expected user first. No
  value means no client is registered and no link is posted; the attempt fails
  with `reason: "identity_unverifiable"` and `retryable: false`, since only
  configuration can fix it. The authorization request then adds the `openid`
  scope, so the zone issues a token its UserInfo endpoint accepts.
- After the sign-in: `completeAuthorization` redeems the code, resolves the
  expected user again (it is never journaled into eve's resume state), asks
  the zone's UserInfo endpoint who the new token belongs to, and compares that
  `sub` to the expected value as an exact string. A different user fails with
  `reason: "identity_mismatch"`; a lookup that returns nothing or throws, a
  failed UserInfo call, or a response without `sub` fails with
  `reason: "identity_unverifiable"`. Both are `retryable: false` and store
  nothing. Who signed in is read from UserInfo, never from the token.
- On use: `getToken` serves this definition a grant only when the grant's
  verified `subject` equals the value resolved for the current principal. A
  grant verified for someone else stays in the store for definitions it does
  cover; this one parks for a fresh sign-in.

Error messages name neither account, because eve shows them to the model or
the user. A refresh keeps the verified `subject` without another UserInfo call:
a refresh continues the same grant, and the zone resolves the user from the
refresh token itself. A refresh the zone answers with
`insufficient_authorization` deletes the grant and parks, like `invalid_grant`.

**Setup the check depends on.** Matching works only when the zone's user
identifier is the value your function returns. Configure a zone identity
provider with its User Identifier Claim set to that value (for example
`email`); users created after that setting get it as their identifier, users
created before it keep their old one, and the Keycard-assigned default never
matches a host value, so until the zone is configured every check fails closed
with `identity_unverifiable` or `identity_mismatch`. Using the chat platform
itself as the zone identity provider is the other route.

Keep `expectedSubject` cheap, or cache it in the host: the package does not
cache it and calls it on every `getToken`.

`prompt: "login"` sets `prompt=login` on the sign-in URL (OIDC Core 1.0
section 3.1.2.1), so the browser re-authenticates at the zone instead of
silently reusing a session that belongs to someone else. It works with or
without `expectedSubject`; `"login"` is the only accepted value.

One caveat from eve itself, on eve before 0.81.0: those versions emit
`authorization.completed` with outcome `authorized` when the turn resumes after
the callback, before this package's `completeAuthorization` runs. A sign-in the
identity check rejects is therefore first reported as connected, then fails on
first use with the reason above. No grant is stored in that case, so the
misreport is cosmetic. Eve 0.81.0 and later report the sign-in after
`completeAuthorization` settles (vercel/eve#4762), and the peer range still
admits the older releases.

### Plugging a durable grant store

The default store is process-local, so a restarted agent parks once more for
each user. To keep grants across processes, pass `tokens` an object of this
shape:

```ts
import type { AuthorizedGrant, GrantStore } from "@keycardai/eve";

export function redisGrantStore(redis: {
  hgetall(key: string): Promise<Record<string, string>>;
  hset(key: string, field: string, value: string): Promise<unknown>;
  hdel(key: string, field: string): Promise<unknown>;
}): GrantStore {
  const key = (principal: string) => `keycard:grants:${principal}`;
  return {
    async list(principal) {
      const rows = await redis.hgetall(key(principal));
      return Object.values(rows).map((row) => JSON.parse(row) as AuthorizedGrant);
    },
    async put(principal, grant) {
      await redis.hset(key(principal), grant.id, JSON.stringify(grant));
    },
    async remove(principal, grantId) {
      await redis.hdel(key(principal), grantId);
    },
  };
}
```

Every method is async, and `put` with an `id` already held replaces that grant
(a refresh rewrites the rotated pair under the same `id`). The same three
methods map onto Upstash Redis's `hgetall`, `hset` and `hdel`, or any other
key-value backend.

Choosing a durable store puts refresh tokens at rest in that backend. Each one
is a long-lived credential for the user's resources, so the backend's access
control and encryption are yours to provide. This package never writes a grant
into eve's session attributes for that reason: a refresh token must not enter
eve's durable state.

## Parity with `@keycardai/langchain`

The two packages implement the same Keycard access model against different
framework primitives. What LangChain needs middleware and interrupts for, eve
already owns:

| `@keycardai/langchain` | `@keycardai/eve` |
| --- | --- |
| `keycardAccess()` middleware wrapping tool execution | connection `auth` definitions; eve calls `getToken` at the tool boundary and attaches the bearer itself |
| `Access.asSelf()`, `Access.onBehalfOf()`, `Access.impersonate()` | `Keycard.asSelf()`, `Keycard.onBehalfOf()`, `Keycard.impersonate()` |
| LangGraph `interrupt()` for sign-in and consent | eve durable parks driven by `ConnectionAuthorizationRequiredError` and the `authorization.required` event |
| middleware-managed token cache and per-run identity | eve's per-step credential cache and session principal (`ctx.session.auth.current`) |
| middleware keeping credentials out of tool arguments | eve keeping credentials out of the model's view by construction, since auth never appears in a tool's input schema |
| `subjectTokenExpired()` decode-only expiry check | the same check, exported here as well |
| fake zone client from `@keycardai/langchain/testing` | fake zone client from `@keycardai/eve/testing` |

There is no middleware to install here, and no tool wrapper. The package
supplies auth functions and auth definitions, and eve does the rest.

## Testing offline

`@keycardai/eve/testing` provides seams that take no network:

```ts
import { fakeZoneClient, userPrincipal, validJwt } from "@keycardai/eve/testing";
import { Keycard, memorySubjectTokenStore } from "@keycardai/eve";

const client = fakeZoneClient({
  failResources: { "https://calendar.example.com": new Error("exchange refused") },
});
const subjectTokens = memorySubjectTokenStore();
subjectTokens.set("https://zone.example.com|user-1", validJwt(3600));

const auth = Keycard.onBehalfOf({
  resource: "https://calendar.example.com",
  client,
  subjectTokens,
});
```

`fakeZoneClient()` records every exchange, impersonation, and client
credentials call, and can fail one resource or every request. `keycardAuth()`
takes a `verify` seam in place of the JWKS-backed verifier, and
`Keycard.interactive()` takes a `flow` seam in place of the web-flow calls:
`begin`, `complete`, `register` for per-attempt clients, `refresh`, and
`userinfo` for the sign-in identity check. A flow without `register` is rejected
at construction unless a `clientId` is also given, as is a flow without
`userinfo` when `expectedSubject` is set, and `clientSecret` or
`applicationCredential` without `clientId`, so a test cannot accidentally exercise a combination that cannot work in
production. An injected `client` or `flow` supersedes `zoneUrl`, so a test needs
no zone.

## Keycard gateway MCP proxies

A Keycard gateway MCP proxy is a connection like any other MCP server: point
`defineMcpClientConnection` at the proxy's resource URL and give it the same
Keycard auth factory. The token the factory exchanges for that resource carries
the `target` claim the gateway routes on, so it works there as it does against
a server reached directly, which is what the examples above do.
