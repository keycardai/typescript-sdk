import {
  AuthProviderConfigurationError,
  AuthorizationDeniedError,
  beginAuthorization,
  completeAuthorization,
  fetchAuthorizationServerMetadata,
  fetchUserInfo,
  refreshAuthorization,
  RefreshGrantError,
  providesClientAuthentication,
  registerClient,
  StateMismatchError,
  type ApplicationCredential,
  type AuthorizationRedirect,
  type BeginAuthorizationOptions,
  type CompleteAuthorizationOptions,
  type CompleteWithCredentialOptions,
  type OAuthAuthorizationServerMetadata,
  type RefreshAuthorizationOptions,
  type RefreshWithCredentialOptions,
  type TokenResponse,
  type UserInfoResponse,
} from "@keycardai/oauth";
import { WorkloadIdentity } from "@keycardai/oauth/server";
import type {
  ConnectionPrincipal,
  InteractiveAuthorizationDefinition,
  TokenResult,
} from "eve/connections";
import type { JsonValue } from "./json.js";

import { DEFAULT_CALLBACK_PATH, encodeCallbackState } from "./callbackRoute.js";
import { expiresAt } from "./config.js";
import {
  AuthorizationFailedError,
  AuthorizationRequiredError,
  FailureReason,
} from "./errors.js";
import { omitWhenPrinted } from "./printed.js";
import { principalKey } from "./subjectTokens.js";

/** A grant is refreshed once it is this close to its advisory expiry. */
const REFRESH_SKEW_MS = 60_000;

/**
 * The state journaled between eve's begin and callback steps.
 *
 * Every field is JSON, so the value satisfies eve's JSON bound and
 * survives the durable step boundary the park crosses. `clientId` is journaled
 * because each attempt may run as its own registered client, and only that
 * client can redeem the code. Nothing secret is journaled: registered clients
 * are public and PKCE-bound, and a static client's secret or credential stays
 * in the definition (see {@link interactive}).
 *
 * The state `interactive` returns prints without `codeVerifier` in
 * `util.inspect` and `console.log`. JSON keeps it, so the journaled state
 * still redeems the code.
 */
export interface KeycardResumeState {
  readonly state: string;
  readonly codeVerifier: string;
  readonly resources: readonly string[];
  /** The `redirect_uri` the authorization request carried. */
  readonly callbackUrl: string;
  readonly clientId: string;
  readonly [key: string]: JsonValue;
}

/**
 * A completed authorization for one principal.
 *
 * `resources` and `scopes` are what the zone granted, and decide which
 * connections the grant serves. `clientId` is the client the grant was issued
 * to, and the client a refresh runs as. `id` is stable across refreshes, so a
 * store can replace the rotated pair in place. `subject` is the zone user the
 * sign-in was verified as, set only by a definition with `expectedSubject`.
 */
/**
 * A grant this package builds prints without `accessToken` and
 * `refreshToken` through `util.inspect` and `console.log`. `JSON.stringify`
 * writes them.
 */
export interface AuthorizedGrant {
  readonly id: string;
  readonly accessToken: string;
  readonly expiresAt?: number;
  readonly refreshToken?: string;
  readonly clientId: string;
  readonly resources: readonly string[];
  readonly scopes: readonly string[];
  readonly subject?: string;
  /** Whether the sign-in token response granted offline access. */
  readonly background?: boolean;
}

/**
 * Where completed grants live between turns, keyed by principal.
 *
 * eve caches a resolved bearer for the duration of a step and reruns
 * `getToken` after that; this store is what makes a later step reuse the grant
 * a user already completed instead of parking again. `put` with an `id` the
 * store already holds replaces that grant. The default is process-local, so a
 * fresh process re-parks. A durable implementation (Redis, Upstash Redis) keeps the
 * grant, refresh token included, at rest in that backend; eve's session
 * attributes are never used, so no credential enters eve's durable state.
 */
export interface GrantStore {
  list(principal: string): Promise<readonly AuthorizedGrant[]>;
  put(principal: string, grant: AuthorizedGrant): Promise<void>;
  remove(principal: string, grantId: string): Promise<void>;
}

/** What one authorization attempt needs its own OAuth client for. */
export interface RegisterAttemptClientOptions {
  /** eve's callback URL for this attempt. The client's only redirect URI. */
  readonly redirectUri: string;
  /** Name the zone shows on the consent screen. */
  readonly clientName?: string;
  readonly scopes?: readonly string[];
}

/** A client the authorization server issued for one attempt. */
export interface RegisteredClient {
  readonly clientId: string;
  /**
   * Only ever set by a server that ignored the public-client registration
   * request. {@link interactive} refuses such a client rather than journaling
   * a secret into eve's durable state.
   */
  readonly clientSecret?: string;
}

/** The web-flow calls this adapter makes, as one seam for tests. */
export interface WebAppFlow {
  begin(options: BeginAuthorizationOptions): Promise<AuthorizationRedirect>;
  /**
   * Redeems the code. Carries `credential` instead of `clientId` when the
   * definition's `applicationCredential` authenticates the static client.
   */
  complete(
    options: CompleteAuthorizationOptions | CompleteWithCredentialOptions,
  ): Promise<TokenResponse>;
  /**
   * Registers the client for one attempt (RFC 7591). Required when no static
   * `clientId` is configured or derived from `WorkloadIdentity`, and unused
   * when one is.
   */
  register?(options: RegisterAttemptClientOptions): Promise<RegisteredClient>;
  /**
   * Refreshes a grant at the token endpoint. When absent, a grant near expiry
   * parks for a fresh sign-in instead. Carries `credential` instead of
   * `clientId` for a grant issued to the static client when the definition's
   * `applicationCredential` authenticates it.
   */
  refresh?(
    options: RefreshAuthorizationOptions | RefreshWithCredentialOptions,
  ): Promise<TokenResponse>;
  /**
   * Fetches the signed-in user's claims for an access token (OIDC Core 1.0
   * section 5.3). Required when `expectedSubject` is configured.
   */
  userinfo?(accessToken: string): Promise<UserInfoResponse>;
}

/**
 * Names the zone user a principal must sign in as: the `sub` the zone's
 * UserInfo endpoint returns for that user, or nothing when the deployment
 * knows no zone user for the principal. Called on every `getToken`, so keep it
 * cheap or cache it in the host.
 */
export type ExpectedSubjectResolver = (
  principal: ConnectionPrincipal,
) => string | undefined | Promise<string | undefined>;

export interface KeycardInteractiveOptions {
  /** The resource URL the authorization is scoped to. */
  resource: string;
  /** Keycard zone URL (issuer). Required unless `flow` is given. */
  zoneUrl?: string;
  /**
   * The client id of one of the agent's Keycard Application credentials: a
   * password credential's identifier, or the public ID of a v2 token
   * credential (the `clientId` its `WorkloadIdentity` is built with). Set, the
   * browser flow runs as that Application, a confidential client, through the
   * stable callback route (`keycardCallbackRoute`): no client is registered,
   * `redirect_uri` is the attempt callback's origin plus `callbackPath`, and
   * `clientSecret` or `applicationCredential` authenticates the code
   * redemption and every refresh. The Application must register
   * `<origin><callbackPath>` as a redirect URI.
   *
   * Omitted with a `WorkloadIdentity`, this defaults to the credential's
   * `clientId`. Without a credential, the client is registered per attempt
   * instead: eve mints a fresh callback URL per attempt and RFC 9700 requires
   * `redirect_uri` to match a registered value exactly, so without the stable
   * route no fixed client can name it. That path stays for an agent with no
   * Application credential and for a preview deployment whose URL is not
   * registered on the Application.
   *
   * A Keycard application `identifier` is not a client id: the zone rejects a
   * value like `urn:app:my-agent` at `/authorize`.
   */
  clientId?: string;
  /**
   * Secret of the `clientId` credential. Requires `clientId`; mutually
   * exclusive with `applicationCredential`.
   */
  clientSecret?: string;
  /**
   * Authenticates the code redemption and every refresh of the static client
   * with the credential's `clientAuthentication`, as an alternative to
   * `clientSecret`. Requires an explicit `clientId` unless supplied by
   * `WorkloadIdentity`; mutually exclusive with `clientSecret`. A
   * `WorkloadIdentity` (Vercel OIDC, for one) must carry `clientId` naming a
   * v2 token credential of the same Application, and any explicit `clientId`
   * must match it. The credential stays in this definition: it is never
   * journaled or stored with a grant, so a stored grant refreshes only through
   * a definition that holds it.
   */
  applicationCredential?: ApplicationCredential;
  /**
   * Path of the stable callback route (`keycardCallbackRoute({ path })`).
   * Read only when `clientId` is set or derived. Defaults to `/keycard/callback`.
   */
  callbackPath?: string;
  /**
   * Name shown on the zone's consent screen for a per-attempt client.
   * Defaults to `connectionName`.
   */
  clientName?: string;
  /**
   * Initial access token (RFC 7591 section 3.1) for a zone whose registration
   * endpoint is authenticated. Unset for an open registration endpoint.
   */
  initialAccessToken?: string;
  /**
   * Scopes requested in the authorization request, and the scopes a stored
   * grant must cover to serve this connection.
   */
  requestScopes?: string | readonly string[];
  /** Requests background access at sign-in and requires a background grant. Defaults to false. */
  background?: boolean;
  /**
   * Extra resources authorized alongside `resource`. The resulting grant
   * serves every connection whose resource it covers.
   */
  additionalResources?: readonly string[];
  /**
   * Name used in the challenge, error messages and eve's authorization
   * events. Display text only, never a store key; two definitions in one
   * process may not share it.
   */
  connectionName?: string;
  /** Store for completed grants. Defaults to a process-local store. */
  tokens?: GrantStore;
  /** Web-flow seam. Replaces the zone calls, so tests take no network. */
  flow?: WebAppFlow;
  /**
   * Binds a completed sign-in to the principal that asked. A chat principal is
   * not a zone identity, and the sign-in link can be completed by whoever
   * opens it, in a browser already signed in as someone else. With this set,
   * the authorization request adds the `openid` scope, and after the code is
   * redeemed the zone's UserInfo `sub` must equal the resolved value exactly,
   * or nothing is stored. A stored grant is served to this definition only
   * while its `subject` equals the value resolved for the current principal.
   * Requires `zoneUrl`, or an injected `flow` with `userinfo`.
   */
  expectedSubject?: ExpectedSubjectResolver;
  /**
   * `"login"` sets `prompt=login` on the sign-in URL (OIDC Core 1.0 section
   * 3.1.2.1), so the browser re-authenticates instead of reusing a session
   * signed in as someone else. The only accepted value.
   */
  prompt?: "login";
}

/** Connection names taken by `interactive()` definitions in this process. */
const definedConnectionNames = new Set<string>();

/** Forgets every defined connection name. For tests that define many. */
export function resetInteractiveDefinitions(): void {
  definedConnectionNames.clear();
}

/**
 * Interactive connection auth backed by the zone's web authorization flow.
 *
 * The three callbacks eve drives:
 *
 * - `getToken` returns a token when the store holds a grant for the principal
 *   whose resources cover this connection's resource and whose scopes cover
 *   `requestScopes`, refreshing it first when it is near expiry and holds a
 *   refresh token. Otherwise it throws `ConnectionAuthorizationRequiredError`,
 *   and eve emits `authorization.required`, runs `startAuthorization` in a
 *   durable step, and parks the turn on its own callback webhook.
 * - `startAuthorization` registers the attempt's client (unless `clientId` is
 *   set), begins the authorization-code flow with PKCE for the connection's
 *   resources against the redirect URI (eve's minted callback URL, or the
 *   stable `keycardCallbackRoute` with `clientId`), and returns the challenge
 *   URL plus the state, verifier, resources, redirect URI and client id as
 *   resume state.
 * - `completeAuthorization` redeems the callback as the journaled client and
 *   stores the resulting grant.
 *
 * Resuming without a completed authorization cannot yield a credential: only
 * `completeAuthorization` writes the store, and a denied, mismatched, or failed
 * callback writes nothing, so a resumed turn either finds a real grant or parks
 * again. eve settles each parked authorization once, so that is terminal rather
 * than a loop.
 *
 * The client is registered per attempt unless `clientId` is set. eve mints a
 * fresh callback URL for every attempt, while RFC 9700 requires the
 * authorization server to match `redirect_uri` against the client's registered
 * list by exact string comparison, so no fixed registration can name a URL that
 * is generated later. Each attempt therefore gets a public, PKCE-bound client
 * whose one redirect URI is the callback that attempt returns to. Those client
 * records accumulate in the zone; a server that returns
 * `registration_client_uri` and `registration_access_token` allows RFC 7592
 * deletion once a grant settles.
 *
 * With `clientId` (or a `WorkloadIdentity` that supplies it) and
 * `clientSecret` or `applicationCredential`, the agent signs users in as its
 * own Keycard Application instead: `redirect_uri` is the stable
 * `keycardCallbackRoute` on the attempt callback's origin, `state` is the
 * flow's random value followed by the base64url attempt callback URL, the
 * route forwards the zone's redirect to that URL, and the redemption and every
 * refresh authenticate with the secret or the credential's client
 * authentication. No client is registered. A `WorkloadIdentity` over a
 * Vercel OIDC token signs users in this way with no secret at all; when
 * `clientId` is omitted it defaults to the credential's `clientId`, and an
 * explicit `clientId` must match it.
 *
 * Grants are keyed by principal, never by `connectionName`, so two connections
 * never share a token through a shared name and `evict` on one cannot clear the
 * other's grant. A grant obtained with `additionalResources` serves every
 * connection whose resource it covers, so listing the agent's resources on one
 * connection yields one sign-in.
 *
 * Discovery is memoized per definition. Registration is not, because the
 * redirect URI it binds is different every time.
 */
export function interactive(
  options: KeycardInteractiveOptions,
): InteractiveAuthorizationDefinition<KeycardResumeState> {
  if (!options.resource || !options.resource.trim()) {
    throw new AuthProviderConfigurationError(
      "interactive requires a resource URL",
    );
  }
  if (!options.flow && !options.zoneUrl) {
    throw new AuthProviderConfigurationError(
      "interactive requires zoneUrl, or an injected flow",
    );
  }

  const connectionName = options.connectionName ?? options.resource;
  if (definedConnectionNames.has(connectionName)) {
    throw new AuthProviderConfigurationError(
      `interactive connectionName "${connectionName}" is already defined in this process. ` +
        "The name is display text, not a token key, so give each connection its own.",
    );
  }
  const tokens = options.tokens ?? memoryAuthorizedTokenStore();
  const flow =
    options.flow ??
    zoneWebAppFlow(options.zoneUrl!, {
      ...(options.initialAccessToken !== undefined
        ? { initialAccessToken: options.initialAccessToken }
        : {}),
    });
  let staticClientId = options.clientId ?? "";
  const credential = options.applicationCredential;
  if (credential !== undefined && options.clientSecret !== undefined) {
    throw new AuthProviderConfigurationError(
      "interactive takes applicationCredential or clientSecret, not both",
    );
  }
  if (options.clientSecret !== undefined && !staticClientId) {
    throw new AuthProviderConfigurationError(
      "interactive clientSecret requires clientId: the secret belongs to the " +
        "Application credential whose client id signs the user in",
    );
  }
  if (credential !== undefined) {
    if (!(credential instanceof WorkloadIdentity) && !staticClientId) {
      throw new AuthProviderConfigurationError(
        "interactive applicationCredential requires clientId: the authorize request " +
          "names the client the credential authenticates as",
      );
    }
    if (!providesClientAuthentication(credential)) {
      throw new AuthProviderConfigurationError(
        "interactive applicationCredential must provide clientAuthentication to " +
          "authenticate the code redemption and refresh",
      );
    }
    try {
      credential.checkClientAuthentication?.();
    } catch (cause) {
      throw new AuthProviderConfigurationError(
        `interactive applicationCredential cannot authenticate the sign-in: ${
          cause instanceof Error ? cause.message : String(cause)
        }`,
      );
    }
    if (credential instanceof WorkloadIdentity) {
      // checkClientAuthentication() above guarantees a non-empty clientId.
      const credentialClientId = credential.clientId!;
      if (options.clientId === undefined) {
        staticClientId = credentialClientId;
      } else if (options.clientId !== credentialClientId) {
        throw new AuthProviderConfigurationError(
          "interactive clientId does not match the WorkloadIdentity credential's clientId",
        );
      }
    }
  }
  const callbackPath = options.callbackPath ?? DEFAULT_CALLBACK_PATH;
  const clientName = options.clientName ?? connectionName;
  const resources = [options.resource, ...(options.additionalResources ?? [])];
  const scopes = splitScopes(options.requestScopes);
  const background = options.background === true;

  if (options.prompt !== undefined && options.prompt !== "login") {
    throw new AuthProviderConfigurationError(
      `interactive prompt must be "login" when set; got ${JSON.stringify(options.prompt)}`,
    );
  }
  const expectedSubject = options.expectedSubject;
  if (expectedSubject && !flow.userinfo) {
    throw new AuthProviderConfigurationError(
      "interactive expectedSubject requires a flow with userinfo(); the " +
        "injected flow has no userinfo()",
    );
  }
  // The identity check needs an access token the zone's UserInfo accepts, which
  // the zone issues when the request carries openid.
  const authScopes =
    expectedSubject && !scopes.includes("openid")
      ? [...scopes, "openid"]
      : scopes;

  if (!staticClientId && !flow.register) {
    throw new AuthProviderConfigurationError(
      "interactive was given no clientId, so it registers a client per attempt, but the " +
        "injected flow has no register()",
    );
  }
  definedConnectionNames.add(connectionName);

  const covers = (grant: AuthorizedGrant): boolean =>
    grant.resources.includes(options.resource) &&
    scopes.every((scope) => grant.scopes.includes(scope));

  /**
   * The zone user this principal must sign in as, trimmed, or undefined when
   * the host knows none. A throwing resolver fails `identity_unverifiable`;
   * that is retryable before anything has been issued and not once the code
   * is redeemed. The message carries no identifier from either side, because
   * eve shows it to the model or the user.
   */
  const resolveExpectedSubject = async (
    principal: ConnectionPrincipal,
    step: "start" | "complete" | "serve",
  ): Promise<string | undefined> => {
    let value: string | undefined;
    try {
      value = await expectedSubject!(principal);
    } catch {
      throw new AuthorizationFailedError(connectionName, {
        message:
          "The zone identity expected for this user could not be resolved, so the " +
          "sign-in cannot be verified.",
        reason: FailureReason.IDENTITY_UNVERIFIABLE,
        retryable: step !== "complete",
      });
    }
    const trimmed = typeof value === "string" ? value.trim() : "";
    return trimmed.length > 0 ? trimmed : undefined;
  };

  const noExpectedSubject = (): AuthorizationFailedError =>
    new AuthorizationFailedError(connectionName, {
      message:
        "No zone identity is configured for this user, so the sign-in cannot be " +
        "verified.",
      reason: FailureReason.IDENTITY_UNVERIFIABLE,
      retryable: false,
    });

  /**
   * Asks the zone who the redeemed token belongs to and compares that `sub` to
   * the expected value as an exact string. The token itself is never decoded
   * for this (RFC 9068 section 6). Every failure is final: the code is spent.
   */
  const verifySignedInUser = async (
    accessToken: string,
    expected: string,
  ): Promise<string> => {
    let info: UserInfoResponse;
    try {
      info = await flow.userinfo!(accessToken);
    } catch {
      throw new AuthorizationFailedError(connectionName, {
        message:
          "The zone did not confirm who completed the sign-in, so it was not kept.",
        reason: FailureReason.IDENTITY_UNVERIFIABLE,
        retryable: false,
      });
    }
    const sub = typeof info?.sub === "string" ? info.sub : "";
    if (sub.length === 0) {
      throw new AuthorizationFailedError(connectionName, {
        message:
          "The zone did not confirm who completed the sign-in, so it was not kept.",
        reason: FailureReason.IDENTITY_UNVERIFIABLE,
        retryable: false,
      });
    }
    if (sub !== expected) {
      throw new AuthorizationFailedError(connectionName, {
        message:
          "The sign-in was completed by a different user than the one who asked, " +
          "so it was not kept. Sign in again as yourself.",
        reason: FailureReason.IDENTITY_MISMATCH,
        retryable: false,
      });
    }
    return sub;
  };

  /**
   * The client this attempt runs as: the configured one, or a fresh public
   * client whose single redirect URI is this attempt's callback.
   */
  const clientForAttempt = async (
    callbackUrl: string,
    attemptScopes: readonly string[],
  ): Promise<string> => {
    if (staticClientId) return staticClientId;
    let registered: RegisteredClient;
    try {
      registered = await flow.register!({
        redirectUri: callbackUrl,
        clientName,
        ...(attemptScopes.length > 0 ? { scopes: attemptScopes } : {}),
      });
    } catch (cause) {
      throw new AuthorizationFailedError(connectionName, {
        message:
          cause instanceof Error
            ? `Registering the OAuth client for this authorization failed: ${cause.message}`
            : "Registering the OAuth client for this authorization failed",
        reason: FailureReason.ACQUISITION_FAILED,
        retryable: true,
      });
    }
    if (registered.clientSecret) {
      throw new AuthorizationFailedError(connectionName, {
        message:
          "The authorization server issued a confidential client for an authorization " +
          "registered as public. Redeeming it would mean journaling a client secret into " +
          "eve's durable resume state, so the attempt was abandoned instead. Configure a " +
          "static clientId for this connection.",
        reason: FailureReason.ACQUISITION_FAILED,
        retryable: false,
      });
    }
    return registered.clientId;
  };

  /**
   * How a request authenticates as `clientId`. A per-attempt client is public
   * and sends only its id; the static client sends its secret, or, with
   * `applicationCredential`, the credential's client authentication in place
   * of the id (the credential sends its own `client_id`).
   */
  const clientAuthFor = (
    clientId: string,
  ):
    | { credential: ApplicationCredential }
    | { clientId: string; clientSecret?: string } => {
    const isStatic = Boolean(staticClientId) && clientId === staticClientId;
    if (isStatic && credential) return { credential };
    if (isStatic && options.clientSecret) {
      return { clientId, clientSecret: options.clientSecret };
    }
    return { clientId };
  };

  /**
   * Refreshes a near-expiry grant as the client it was issued to. A refused
   * refresh drops the grant so the caller parks for a fresh sign-in.
   */
  const refreshGrant = async (
    principal: string,
    grant: AuthorizedGrant & { refreshToken: string },
    serves: (candidate: AuthorizedGrant) => boolean,
  ): Promise<AuthorizedGrant> => {
    let response: TokenResponse;
    try {
      response = await flow.refresh!({
        refreshToken: grant.refreshToken,
        resources: grant.resources,
        ...(grant.scopes.length > 0 ? { scopes: grant.scopes } : {}),
        ...clientAuthFor(grant.clientId),
      });
    } catch (cause) {
      if (
        cause instanceof RefreshGrantError &&
        (cause.errorCode === "invalid_grant" ||
          cause.errorCode === "insufficient_authorization" ||
          (cause.errorCode === "invalid_client" &&
            !cause.retryable &&
            grant.clientId !== staticClientId))
      ) {
        // A concurrent step may have rotated this grant first, in which case
        // the refresh token we sent is the stale one and the stored grant is
        // the good one.
        const current = (await tokens.list(principal)).find(
          (candidate) => candidate.id === grant.id,
        );
        if (
          current &&
          (current.refreshToken !== grant.refreshToken ||
            current.subject !== grant.subject ||
            current.clientId !== grant.clientId)
        ) {
          if (serves(current) && !expired(current, Date.now())) return current;
        } else {
          await tokens.remove(principal, grant.id);
        }
        throw new AuthorizationRequiredError(connectionName, {
          message:
            `Connection "${connectionName}" requires authorization: the zone refused to ` +
            `refresh the grant (${cause.message}).`,
        });
      }
      throw new AuthorizationFailedError(connectionName, {
        message:
          cause instanceof Error
            ? `Refreshing the grant failed: ${cause.message}`
            : "Refreshing the grant failed",
        reason: FailureReason.ACQUISITION_FAILED,
        retryable: cause instanceof RefreshGrantError ? cause.retryable : true,
      });
    }
    const rotated = grantFromResponse(response, {
      id: grant.id,
      clientId: grant.clientId,
      resources: grant.resources,
      scopes: grant.scopes,
      // A server that rotates nothing leaves the old refresh token valid.
      refreshToken: grant.refreshToken,
      // A refresh continues the same grant (RFC 6749 section 6), so the
      // verified subject carries over without another UserInfo call.
      ...(grant.subject !== undefined ? { subject: grant.subject } : {}),
      ...(grant.background !== undefined ? { background: grant.background } : {}),
    });
    await tokens.put(principal, rotated);
    return rotated;
  };

  return {
    principalType: "user",
    /**
     * No definition-level `displayName`: eve validates an authored connection's
     * `auth` against a closed key list (`completeAuthorization`,
     * `credentialOwner`, `evict`, `getToken`, `principalType`,
     * `startAuthorization`, `vercelConnect`) that omits it. The name rides on the challenge instead, where eve's
     * `stampChallengeDisplayName` falls back to it.
     */
    async getToken({ principal }): Promise<TokenResult> {
      const key = storeKey(principal);
      const now = Date.now();
      const expected = expectedSubject
        ? await resolveExpectedSubject(principal, "serve")
        : undefined;
      // With a check, a grant is covered only when it was verified as the
      // user this principal must be; no expected value covers no grant, so
      // the turn parks and startAuthorization reports why.
      const serves = (grant: AuthorizedGrant): boolean =>
        covers(grant) &&
        (!expectedSubject || (expected !== undefined && grant.subject === expected)) &&
        (!background || grant.background === true);
      const held = (await tokens.list(key)).filter(serves);
      // A grant is usable while its access token is live or while it holds a
      // refresh token that can mint a new one; an expired grant with no refresh
      // token is dead.
      const usable = held.filter((candidate) => !dead(candidate, now));
      let grant =
        usable.find((candidate) => !expired(candidate, now)) ?? usable[0];
      if (!grant) {
        await Promise.all(held.map((stale) => tokens.remove(key, stale.id)));
        throw new AuthorizationRequiredError(connectionName);
      }
      if (nearExpiry(grant, now) && grant.refreshToken && flow.refresh) {
        grant = await refreshGrant(
          key,
          { ...grant, refreshToken: grant.refreshToken },
          serves,
        );
      } else if (expired(grant, now)) {
        // Expired, and this flow cannot refresh it.
        await tokens.remove(key, grant.id);
        throw new AuthorizationRequiredError(connectionName);
      }
      return toTokenResult(grant);
    },
    async startAuthorization({ principal, callbackUrl }) {
      requireUser(principal, connectionName);
      let expected: string | undefined;
      if (expectedSubject) {
        expected = await resolveExpectedSubject(principal, "start");
        if (expected === undefined) throw noExpectedSubject();
      }
      let replacing: AuthorizedGrant | undefined;
      if (background) {
        const candidates = (await tokens.list(storeKey(principal))).filter(
          (grant) =>
            grant.subject === expected &&
            (!staticClientId || grant.clientId === staticClientId) &&
            grant.resources.some((resource) => resources.includes(resource)),
        );
        replacing = candidates.find(covers) ?? candidates[0];
      }
      const attemptResources = replacing
        ? [...new Set([...replacing.resources, ...resources])]
        : resources;
      const attemptScopes = background
        ? [...new Set([...(replacing?.scopes ?? []), ...authScopes, "offline_access"])]
        : authScopes;
      const attemptClientId = await clientForAttempt(callbackUrl, attemptScopes);
      // Confidential path: the Application's registered redirect URI is the
      // stable route on this deployment's origin, and `state` carries the
      // attempt callback URL so the route can forward there.
      const redirectUri = staticClientId
        ? `${new URL(callbackUrl).origin}${callbackPath}`
        : callbackUrl;
      const redirect = await flow.begin({
        clientId: attemptClientId,
        redirectUri,
        resources: attemptResources,
        ...(attemptScopes.length > 0 ? { scopes: attemptScopes } : {}),
      });
      let url = redirect.url;
      let state = redirect.state;
      if (staticClientId) {
        state = encodeCallbackState(redirect.state, callbackUrl);
        const routed = new URL(url);
        routed.searchParams.set("state", state);
        url = routed.toString();
      }
      if (options.prompt) {
        const prompted = new URL(url);
        prompted.searchParams.set("prompt", options.prompt);
        url = prompted.toString();
      }
      return {
        challenge: { url, displayName: connectionName },
        resume: omitWhenPrinted(
          {
            state,
            codeVerifier: redirect.codeVerifier,
            resources: redirect.resources,
            callbackUrl: redirectUri,
            clientId: attemptClientId,
            ...(replacing ? { replacementGrantId: replacing.id } : {}),
          },
          "KeycardResumeState",
          ["codeVerifier"],
        ),
      };
    },
    async completeAuthorization({ principal, callbackUrl, resume, callback }) {
      requireUser(principal, connectionName);
      if (!resume) {
        throw new AuthorizationFailedError(connectionName, {
          message:
            "The authorization callback arrived without the state journaled at the " +
            "begin step, so it cannot be redeemed.",
          reason: FailureReason.INVALID_CALLBACK,
          retryable: false,
        });
      }

      // The attempt's own client, falling back to the configured one for a
      // resume journaled before clientId existed.
      const clientId = resume.clientId || staticClientId;
      let response: TokenResponse;
      try {
        response = await flow.complete({
          callbackParams: { ...callback.params },
          state: resume.state,
          codeVerifier: resume.codeVerifier,
          redirectUri: resume.callbackUrl || callbackUrl,
          ...clientAuthFor(clientId),
        });
      } catch (cause) {
        throw new AuthorizationFailedError(connectionName, {
          message:
            cause instanceof Error ? cause.message : "Authorization failed",
          reason:
            cause instanceof AuthorizationDeniedError
              ? FailureReason.ACCESS_DENIED
              : cause instanceof StateMismatchError
                ? FailureReason.INVALID_CALLBACK
                : FailureReason.ACQUISITION_FAILED,
          retryable: false,
        });
      }

      const approved = response.scope?.includes("offline_access") === true;
      if (background && !approved) {
        throw new AuthorizationFailedError(connectionName, {
          message: "Background access was not granted.",
          reason: FailureReason.BACKGROUND_ACCESS_NOT_GRANTED,
          retryable: false,
        });
      }

      let subject: string | undefined;
      if (expectedSubject) {
        // Resolved again rather than read from the resume state, so the
        // identifier never enters eve's durable state.
        const expected = await resolveExpectedSubject(principal, "complete");
        if (expected === undefined) throw noExpectedSubject();
        subject = await verifySignedInUser(response.accessToken, expected);
      }

      const key = storeKey(principal);
      const replacement = background && typeof resume.replacementGrantId === "string"
        ? (await tokens.list(key)).find((stored) => stored.id === resume.replacementGrantId)
        : undefined;
      const grantedResources = resume.resources.length > 0 ? resume.resources : resources;
      const replaces =
        replacement &&
        replacement.subject === subject &&
        (!staticClientId || replacement.clientId === clientId) &&
        replacement.resources.every((resource) => grantedResources.includes(resource)) &&
        replacement.scopes.every((scope) => response.scope?.includes(scope));
      const grant = grantFromResponse(response, {
        id: replaces ? replacement.id : crypto.randomUUID(),
        clientId,
        resources: grantedResources,
        scopes: authScopes,
        background: approved,
        ...(subject !== undefined ? { subject } : {}),
      });
      await tokens.put(key, grant);
      return toTokenResult(grant);
    },
    /**
     * eve calls this after a rejected bearer. Every grant covering this
     * connection's resource goes, so the next `getToken` parks for a fresh one;
     * grants for other resources stay.
     */
    async evict({ principal }) {
      const key = storeKey(principal);
      const held = await tokens.list(key);
      await Promise.all(
        held
          .filter((grant) => grant.resources.includes(options.resource))
          .map((grant) => tokens.remove(key, grant.id)),
      );
    },
  };
}

/** A process-local store that drops grants once they can no longer mint a token. */
export function memoryAuthorizedTokenStore(): GrantStore {
  const grants = new Map<string, Map<string, AuthorizedGrant>>();
  return {
    async list(principal) {
      const held = grants.get(principal);
      if (!held) return [];
      const now = Date.now();
      for (const [id, grant] of held) {
        if (dead(grant, now)) held.delete(id);
      }
      return [...held.values()];
    },
    async put(principal, grant) {
      let held = grants.get(principal);
      if (!held) {
        held = new Map();
        grants.set(principal, held);
      }
      held.set(grant.id, grant);
    },
    async remove(principal, grantId) {
      grants.get(principal)?.delete(grantId);
    },
  };
}

/** The default flow: the zone's web-app endpoints, with discovery memoized. */
function zoneWebAppFlow(
  issuer: string,
  options: { initialAccessToken?: string } = {},
): WebAppFlow {
  let metadata: Promise<OAuthAuthorizationServerMetadata> | undefined;
  const discover = (): Promise<OAuthAuthorizationServerMetadata> => {
    if (!metadata) {
      // fetchAuthorizationServerMetadata times out after 10 seconds by default.
      // A rejected promise is evicted so the next call retries instead of
      // replaying the same failure for the life of the flow.
      const pending = fetchAuthorizationServerMetadata(issuer);
      pending.catch(() => {
        if (metadata === pending) metadata = undefined;
      });
      metadata = pending;
    }
    return metadata;
  };
  return {
    async begin(beginOptions) {
      return beginAuthorization(issuer, {
        ...beginOptions,
        metadata: await discover(),
      });
    },
    async complete(completeOptions) {
      return completeAuthorization(issuer, {
        ...completeOptions,
        metadata: await discover(),
      });
    },
    async refresh(refreshOptions) {
      return refreshAuthorization(issuer, {
        ...refreshOptions,
        metadata: await discover(),
      });
    },
    async userinfo(accessToken) {
      return fetchUserInfo(issuer, accessToken, { metadata: await discover() });
    },
    /**
     * One public, PKCE-bound client per authorization, holding the single
     * redirect URI that attempt will come back to. `token_endpoint_auth_method:
     * "none"` keeps the resume state free of credentials, and `refresh_token`
     * is requested so a long-lived grant can be renewed without sending the
     * user back through the browser.
     */
    async register({ redirectUri, clientName, scopes }) {
      const registered = await registerClient(
        issuer,
        {
          ...(clientName !== undefined ? { clientName } : {}),
          redirectUris: [redirectUri],
          grantTypes: ["authorization_code", "refresh_token"],
          responseTypes: ["code"],
          tokenEndpointAuthMethod: "none",
          ...(scopes && scopes.length > 0 ? { scope: scopes.join(" ") } : {}),
        },
        options.initialAccessToken !== undefined
          ? { initialAccessToken: options.initialAccessToken }
          : undefined,
      );
      return {
        clientId: registered.clientId,
        ...(registered.clientSecret !== undefined
          ? { clientSecret: registered.clientSecret }
          : {}),
      };
    },
  };
}

/**
 * The grant a token response settles. The server's `scope` is authoritative
 * when present; otherwise the scopes are the ones requested (RFC 6749 section
 * 5.1 lets the server omit `scope` when it granted exactly those).
 */
function grantFromResponse(
  response: TokenResponse,
  issued: {
    id: string;
    clientId: string;
    resources: readonly string[];
    scopes: readonly string[];
    refreshToken?: string;
    subject?: string;
    background?: boolean;
  },
): AuthorizedGrant {
  const expiry = expiresAt(response.expiresIn);
  const refreshToken = response.refreshToken ?? issued.refreshToken;
  const grant: AuthorizedGrant = {
    id: issued.id,
    accessToken: response.accessToken,
    ...(expiry !== undefined ? { expiresAt: expiry } : {}),
    ...(refreshToken !== undefined ? { refreshToken } : {}),
    clientId: issued.clientId,
    resources: [...issued.resources],
    scopes: response.scope ? splitScopes(response.scope) : [...issued.scopes],
    ...(issued.subject !== undefined ? { subject: issued.subject } : {}),
    ...(issued.background !== undefined ? { background: issued.background } : {}),
  };
  return omitWhenPrinted(grant, "AuthorizedGrant", ["accessToken", "refreshToken"]);
}

function expired(grant: AuthorizedGrant, now: number): boolean {
  return grant.expiresAt !== undefined && grant.expiresAt <= now;
}

/** Expired with no refresh token: nothing can mint a new access token. */
function dead(grant: AuthorizedGrant, now: number): boolean {
  return expired(grant, now) && !grant.refreshToken;
}

function nearExpiry(grant: AuthorizedGrant, now: number): boolean {
  return (
    grant.expiresAt !== undefined && grant.expiresAt - REFRESH_SKEW_MS <= now
  );
}

function storeKey(principal: ConnectionPrincipal): string {
  if (principal.type !== "user") return "app";
  return principalKey(principal);
}

function toTokenResult(grant: AuthorizedGrant): TokenResult {
  return omitWhenPrinted(
    { token: grant.accessToken, ...(grant.expiresAt !== undefined ? { expiresAt: grant.expiresAt } : {}) },
    "TokenResult",
    ["token"],
  );
}

function requireUser(
  principal: ConnectionPrincipal,
  connectionName: string,
): void {
  if (principal.type === "user") return;
  throw new AuthorizationFailedError(connectionName, {
    message:
      "Interactive authorization needs a user principal, and the current turn has " +
      "no authenticated user.",
    reason: FailureReason.PRINCIPAL_REQUIRED,
    retryable: false,
  });
}

function splitScopes(scopes: string | readonly string[] | undefined): string[] {
  if (scopes === undefined) return [];
  return Array.isArray(scopes)
    ? [...scopes]
    : (scopes as string).split(" ").filter(Boolean);
}
