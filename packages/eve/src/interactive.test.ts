import { afterEach, beforeEach, describe, expect, it, jest } from "@jest/globals";
import {
  AuthProviderConfigurationError,
  AuthorizationDeniedError,
  RefreshGrantError,
  StateMismatchError,
  type AuthorizationRedirect,
  type BeginAuthorizationOptions,
  type CompleteAuthorizationOptions,
  type CompleteWithCredentialOptions,
  type RefreshAuthorizationOptions,
  type RefreshWithCredentialOptions,
  type ApplicationCredential,
  type TokenResponse,
  type UserInfoResponse,
} from "@keycardai/oauth";
import { ClientSecret, WorkloadIdentity } from "@keycardai/oauth/server";
import type { AuthorizationCallback } from "eve/connections";

import { encodeCallbackState, keycardCallbackRoute } from "./callbackRoute.js";
import { AuthorizationFailedError, FailureReason } from "./errors.js";
import {
  interactive,
  memoryAuthorizedTokenStore,
  resetInteractiveDefinitions,
  type RegisterAttemptClientOptions,
  type RegisteredClient,
  type AuthorizedGrant,
  type WebAppFlow,
} from "./interactive.js";
import {
  appPrincipal,
  connectionContext,
  userPrincipal,
} from "./testing/testUtils.js";

const CALENDAR = "https://calendar.example.com";
const CALLBACK = "https://agent.example.com/connections/calendar/callback";
/** Where a configured clientId sends the zone: the stable route on CALLBACK's origin. */
const STABLE_ROUTE = "https://agent.example.com/keycard/callback";
const STABLE_STATE = encodeCallbackState("state-1", CALLBACK);
const connection = connectionContext();
const PRINCIPAL_KEY = "https://zone.example.com|user-1";

// Every test defines connections afresh, most of them under the default name.
beforeEach(resetInteractiveDefinitions);

interface RecordingFlow extends WebAppFlow {
  readonly begins: BeginAuthorizationOptions[];
  readonly completes: Array<CompleteAuthorizationOptions | CompleteWithCredentialOptions>;
  readonly registrations: RegisterAttemptClientOptions[];
  readonly refreshes: Array<RefreshAuthorizationOptions | RefreshWithCredentialOptions>;
  /** Access tokens `userinfo` was asked about, in order. */
  readonly userinfos: string[];
}

function recordingFlow(
  options: {
    completion?: Error | TokenResponse;
    registration?: Error | RegisteredClient;
    refresh?: Error | TokenResponse;
    userinfo?: Error | UserInfoResponse;
  } = {},
): RecordingFlow {
  const begins: BeginAuthorizationOptions[] = [];
  const completes: Array<CompleteAuthorizationOptions | CompleteWithCredentialOptions> = [];
  const registrations: RegisterAttemptClientOptions[] = [];
  const refreshes: Array<RefreshAuthorizationOptions | RefreshWithCredentialOptions> = [];
  const userinfos: string[] = [];
  return {
    begins,
    completes,
    registrations,
    refreshes,
    userinfos,
    async begin(beginOptions): Promise<AuthorizationRedirect> {
      begins.push(beginOptions);
      return {
        url: `https://zone.example.com/authorize?state=state-1&redirect_uri=${beginOptions.redirectUri}`,
        state: "state-1",
        codeVerifier: "verifier-1",
        resources: [...(beginOptions.resources ?? [])],
      };
    },
    async complete(completeOptions): Promise<TokenResponse> {
      completes.push(completeOptions);
      const completion = options.completion;
      if (completion instanceof Error) throw completion;
      return (
        completion ?? {
          accessToken: "granted-token",
          tokenType: "Bearer",
          expiresIn: 900,
        }
      );
    },
    async register(registerOptions): Promise<RegisteredClient> {
      registrations.push(registerOptions);
      const registration = options.registration;
      if (registration instanceof Error) throw registration;
      // A different client per attempt, so a test can tell which one redeemed.
      return (
        registration ?? { clientId: `attempt-client-${registrations.length}` }
      );
    },
    async refresh(refreshOptions): Promise<TokenResponse> {
      refreshes.push(refreshOptions);
      const refresh = options.refresh;
      if (refresh instanceof Error) throw refresh;
      return (
        refresh ?? {
          accessToken: "refreshed-token",
          tokenType: "Bearer",
          expiresIn: 900,
          refreshToken: "rotated-refresh",
        }
      );
    },
    async userinfo(accessToken): Promise<UserInfoResponse> {
      userinfos.push(accessToken);
      const userinfo = options.userinfo;
      if (userinfo instanceof Error) throw userinfo;
      return userinfo ?? { sub: ZONE_USER, claims: { sub: ZONE_USER } };
    },
  };
}

/** The zone user the test principal is expected to sign in as. */
const ZONE_USER = "zone-user-1";
const OTHER_ZONE_USER = "zone-user-2";

/** Runs one attempt through begin and complete for `principal`. */
async function authorize(
  auth: ReturnType<typeof interactive>,
  principal = userPrincipal(),
  callbackUrl = CALLBACK,
): Promise<void> {
  const started = await auth.startAuthorization({
    principal,
    connection,
    callbackUrl,
  });
  await auth.completeAuthorization({
    principal,
    connection,
    callbackUrl,
    resume: started.resume,
    callback: callback({ code: "auth-code", state: "state-1" }),
  });
}

/** A flow with no `register`, i.e. one that only supports a static client. */
function staticOnlyFlow(): WebAppFlow {
  const { begin, complete } = recordingFlow();
  return { begin, complete };
}

function callback(params: Record<string, string>): AuthorizationCallback {
  return { params, method: "GET" };
}

describe("interactive background access", () => {
  const DOCS = "https://docs.example.com";
  const foreground: AuthorizedGrant = {
    id: "existing",
    accessToken: "foreground-token",
    clientId: "foreground-client",
    resources: [CALENDAR, DOCS],
    scopes: ["calendar.read", "docs.read"],
    background: false,
  };

  it.each([true, false, undefined])("row 65: adds offline_access only when requested (background=%s)", async (background) => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      flow,
      requestScopes: ["calendar.read", "calendar.read"],
      ...(background === undefined ? {} : { background }),
    });
    await auth.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK });
    expect(flow.begins[0].scopes).toEqual(
      background ? ["calendar.read", "offline_access"] : ["calendar.read", "calendar.read"],
    );
  });

  it("row 65: does not duplicate a manually requested offline_access scope", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      flow,
      background: true,
      requestScopes: ["offline_access", "calendar.read"],
    });
    await auth.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK });
    expect(flow.begins[0].scopes).toEqual(["offline_access", "calendar.read"]);
  });

  it.each([
    { scope: ["offline_access"], approved: true },
    { scope: ["calendar.read"], approved: false },
    { scope: undefined, approved: false },
  ])("row 66: records background from response scope $scope", async ({ scope, approved }) => {
    for (const refreshToken of [undefined, "refresh-token"]) {
      for (const background of [false, undefined]) {
        resetInteractiveDefinitions();
        const tokens = memoryAuthorizedTokenStore();
        const flow = recordingFlow({
          completion: { accessToken: "issued", tokenType: "Bearer", scope, refreshToken },
        });
        await authorize(interactive({
          resource: CALENDAR,
          flow,
          tokens,
          requestScopes: ["offline_access"],
          ...(background === undefined ? {} : { background }),
        }));
        expect(await tokens.list(PRINCIPAL_KEY)).toMatchObject([{ background: approved }]);
      }
    }
  });

  it.each([false, undefined])("row 67: parks without refreshing a covering foreground or legacy grant (%s)", async (approval) => {
    const tokens = memoryAuthorizedTokenStore();
    const { background: _background, ...legacy } = foreground;
    await tokens.put(PRINCIPAL_KEY, {
      ...legacy,
      expiresAt: Date.now() + 30_000,
      refreshToken: "foreground-refresh",
      ...(approval === undefined ? {} : { background: approval }),
    });
    const flow = recordingFlow();
    const auth = interactive({ resource: CALENDAR, flow, tokens, background: true });
    await expect(auth.getToken({ principal: userPrincipal(), connection })).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
    expect(flow.refreshes).toHaveLength(0);
  });

  it("row 68: refreshes a covering background grant and preserves approval without response scope", async () => {
    const tokens = memoryAuthorizedTokenStore();
    await tokens.put(PRINCIPAL_KEY, {
      ...foreground,
      background: true,
      scopes: [...foreground.scopes, "offline_access"],
      expiresAt: Date.now() + 30_000,
      refreshToken: "background-refresh",
    });
    const flow = recordingFlow();
    const auth = interactive({ resource: CALENDAR, flow, tokens, background: true });
    await expect(auth.getToken({ principal: userPrincipal(), connection })).resolves.toMatchObject({
      token: "refreshed-token",
    });
    expect(flow.refreshes).toHaveLength(1);
    expect(await tokens.list(PRINCIPAL_KEY)).toMatchObject([{ background: true }]);
  });

  it("row 69: discards the background grant and parks when refresh is refused", async () => {
    const tokens = memoryAuthorizedTokenStore();
    await tokens.put(PRINCIPAL_KEY, {
      ...foreground,
      background: true,
      expiresAt: Date.now() + 30_000,
      refreshToken: "background-refresh",
    });
    const flow = recordingFlow({
      refresh: new RefreshGrantError("invalid_grant", "Background session ended", {
        retryable: false,
        status: 400,
      }),
    });
    const auth = interactive({ resource: CALENDAR, flow, tokens, background: true });
    await expect(auth.getToken({ principal: userPrincipal(), connection })).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
    expect(flow.refreshes).toHaveLength(1);
    expect(await tokens.list(PRINCIPAL_KEY)).toEqual([]);
  });

  it.each([
    { scope: ["calendar.read"] },
    { scope: undefined },
  ])("row 70: missing approval leaves the previous grant unchanged ($scope)", async ({ scope }) => {
    const tokens = memoryAuthorizedTokenStore();
    await tokens.put(PRINCIPAL_KEY, foreground);
    const flow = recordingFlow({
      completion: {
        accessToken: "unapproved",
        tokenType: "Bearer",
        scope,
        refreshToken: "unapproved-refresh",
      },
    });
    const auth = interactive({ resource: CALENDAR, flow, tokens, background: true });
    await expect(authorize(auth)).rejects.toMatchObject({
      name: "ConnectionAuthorizationFailedError",
      reason: "background_access_not_granted",
      message: "Background access was not granted.",
      retryable: false,
    });
    expect(await tokens.list(PRINCIPAL_KEY)).toEqual([foreground]);
  });

  it.each([false, true])("row 71: no token reaches the parked tool on either callback route (stable=%s)", async (stable) => {
    const attempt = "https://agent.example.com/eve/v1/connections/calendar/callback/attempt-1/token-1";
    const principal = userPrincipal();
    const tokens = memoryAuthorizedTokenStore();
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      flow,
      tokens,
      background: true,
      ...(stable ? { clientId: "application" } : {}),
    });
    await expect(auth.getToken({ principal, connection })).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
    const started = await auth.startAuthorization({ principal, connection, callbackUrl: attempt });
    let callbackUrl = new URL(stable ? STABLE_ROUTE : attempt);
    callbackUrl.searchParams.set("state", started.resume.state);
    callbackUrl.searchParams.set("code", "auth-code");
    if (stable) {
      const response = await keycardCallbackRoute().handler(new Request(callbackUrl), {} as never);
      expect(response.status).toBe(302);
      callbackUrl = new URL(response.headers.get("location")!);
      expect(callbackUrl.pathname).toBe(new URL(attempt).pathname);
    }
    await expect(auth.completeAuthorization({
      principal,
      connection,
      callbackUrl: attempt,
      resume: started.resume,
      callback: callback(Object.fromEntries(callbackUrl.searchParams)),
    })).rejects.toMatchObject({
      name: "ConnectionAuthorizationFailedError",
      reason: "background_access_not_granted",
      retryable: false,
    });
    expect(flow.completes).toHaveLength(1);
    expect(await tokens.list(PRINCIPAL_KEY)).toEqual([]);
  });

  it.each([false, true])("row 36: refuses unchecked grants during a checked refresh (prior writer=%s)", async (priorWriter) => {
    const tokens = memoryAuthorizedTokenStore();
    const verified = {
      ...foreground,
      subject: ZONE_USER,
      expiresAt: Date.now() + 30_000,
      refreshToken: "checked-refresh",
    };
    await tokens.put(PRINCIPAL_KEY, verified);
    const unchecked = interactive({
      resource: CALENDAR,
      connectionName: "Unchecked background",
      background: true,
      tokens,
      flow: recordingFlow({
        completion: {
          accessToken: "unchecked-token",
          tokenType: "Bearer",
          scope: ["calendar.read", "docs.read", "offline_access"],
          refreshToken: "unchecked-refresh",
        },
      }),
    });
    const checked = interactive({
      resource: CALENDAR,
      expectedSubject: () => ZONE_USER,
      tokens,
      flow: {
        ...recordingFlow(),
        async refresh() {
          if (priorWriter) {
            const { subject: _subject, ...unverified } = verified;
            await tokens.put(PRINCIPAL_KEY, {
              ...unverified,
              accessToken: "unchecked-token",
              refreshToken: "unchecked-refresh",
              background: true,
            });
          } else {
            await authorize(unchecked);
            expect(await tokens.list(PRINCIPAL_KEY)).toContainEqual(verified);
          }
          throw new RefreshGrantError("invalid_grant", "session ended", { retryable: false });
        },
      },
    });

    await expect(checked.getToken({ principal: userPrincipal(), connection })).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
    expect(await tokens.list(PRINCIPAL_KEY)).toMatchObject([{ accessToken: "unchecked-token" }]);
  });

  it("row 72: replaces a grant with the union of coverage for both connections", async () => {
    const tokens = memoryAuthorizedTokenStore();
    await tokens.put(PRINCIPAL_KEY, foreground);
    const scopes = ["calendar.read", "docs.read", "calendar.write", "offline_access"];
    const flow = recordingFlow({
      completion: { accessToken: "combined", tokenType: "Bearer", scope: scopes },
    });
    const auth = interactive({
      resource: CALENDAR,
      additionalResources: ["https://mail.example.com"],
      requestScopes: ["calendar.read", "calendar.write"],
      flow,
      tokens,
      background: true,
    });
    const docs = interactive({ resource: DOCS, requestScopes: ["docs.read"], flow, tokens });
    await authorize(auth);
    expect(flow.begins[0]).toMatchObject({
      resources: [CALENDAR, DOCS, "https://mail.example.com"],
      scopes,
    });
    expect(await tokens.list(PRINCIPAL_KEY)).toMatchObject([{ id: foreground.id, background: true }]);
    for (const connectionAuth of [auth, docs]) {
      await expect(connectionAuth.getToken({ principal: userPrincipal(), connection })).resolves.toMatchObject({
        token: "combined",
      });
    }
    expect(flow.begins).toHaveLength(1);
  });

  it("keeps a foreground grant issued to another confidential client", async () => {
    const tokens = memoryAuthorizedTokenStore();
    await tokens.put(PRINCIPAL_KEY, {
      ...foreground,
      expiresAt: Date.now() + 30_000,
      refreshToken: "foreground-refresh",
    });
    const backgroundFlow = recordingFlow({
      completion: {
        accessToken: "background-token",
        tokenType: "Bearer",
        scope: ["calendar.read", "docs.read", "offline_access"],
        refreshToken: "background-refresh",
        expiresIn: 30,
      },
    });
    const auth = interactive({
      resource: CALENDAR,
      clientId: "background-client",
      clientSecret: "background-secret",
      requestScopes: ["calendar.read"],
      background: true,
      tokens,
      flow: backgroundFlow,
    });
    await authorize(auth);
    expect(backgroundFlow.begins[0].resources).toEqual([CALENDAR]);
    const foregroundFlow = recordingFlow();
    const docs = interactive({
      resource: DOCS,
      clientId: foreground.clientId,
      clientSecret: "foreground-secret",
      requestScopes: ["docs.read"],
      tokens,
      flow: {
        ...foregroundFlow,
        async refresh(options) {
          if (!("clientSecret" in options) || options.clientSecret !== "foreground-secret") {
            throw new RefreshGrantError("invalid_client", "client authentication required", { retryable: false });
          }
          return foregroundFlow.refresh!(options);
        },
      },
    });
    await expect(docs.getToken({ principal: userPrincipal(), connection })).resolves.toMatchObject({
      token: "refreshed-token",
    });
    expect(foregroundFlow.refreshes[0]).toMatchObject({
      clientId: foreground.clientId,
      clientSecret: "foreground-secret",
      refreshToken: "foreground-refresh",
    });
    expect(await tokens.list(PRINCIPAL_KEY)).toHaveLength(2);
  });

  it.each([false, true])("row 72: keeps a grant whose current coverage was not approved (expanded=%s)", async (expanded) => {
    const tokens = memoryAuthorizedTokenStore();
    const earlier = { ...foreground, scopes: expanded ? ["calendar.read"] : foreground.scopes };
    await tokens.put(PRINCIPAL_KEY, earlier);
    const flow = recordingFlow({
      completion: {
        accessToken: "background-token",
        tokenType: "Bearer",
        scope: ["calendar.read", "offline_access"],
      },
    });
    const auth = interactive({
      resource: CALENDAR,
      requestScopes: ["calendar.read"],
      flow,
      tokens,
      background: true,
    });
    const principal = userPrincipal();
    const { resume } = await auth.startAuthorization({ principal, connection, callbackUrl: CALLBACK });
    expect(resume.replacementGrantId).toBe(foreground.id);
    if (expanded) await tokens.put(PRINCIPAL_KEY, foreground);

    await expect(auth.completeAuthorization({
      principal, connection, callbackUrl: CALLBACK, resume,
      callback: callback({ code: "auth-code", state: "state-1" }),
    })).resolves.toMatchObject({ token: "background-token" });
    expect(await tokens.list(PRINCIPAL_KEY)).toEqual([
      foreground,
      expect.objectContaining({ id: expect.not.stringMatching(/^existing$/), background: true }),
    ]);
    const docs = interactive({ resource: DOCS, requestScopes: ["docs.read"], flow, tokens });
    await expect(docs.getToken({ principal, connection })).resolves.toMatchObject({
      token: "foreground-token",
    });
  });
});

describe("interactive", () => {
  it("parks the turn through eve's authorization-required error", async () => {
    const auth = interactive({ resource: CALENDAR, flow: recordingFlow() });

    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
      connectionName: CALENDAR,
    });
    expect(auth.principalType).toBe("user");
  });

  it("keeps off the keys eve's connection validator rejects", async () => {
    const auth = interactive({
      resource: CALENDAR,
      connectionName: "Calendar",
      flow: recordingFlow(),
    });

    // eve validates an authored connection's `auth` against this closed list
    // (eve 0.84 dropped `credentialOwner` from it; `displayName` is outside it
    // on 0.71.3, the peer floor);
    // a key outside it fails the build for every connection using it. This
    // package sets none of the optional ones.
    const allowed = [
      "completeAuthorization",
      "evict",
      "getToken",
      "principalType",
      "startAuthorization",
      "vercelConnect",
    ];
    expect(Object.keys(auth).filter((key) => !allowed.includes(key))).toEqual(
      [],
    );
    expect(auth).not.toHaveProperty("displayName");

    // The name still reaches the sign-in prompt, on the challenge, which is
    // where eve's stampChallengeDisplayName falls back to.
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });
    expect(started.challenge.displayName).toBe("Calendar");
  });

  it("retries discovery after a failed attempt instead of replaying the rejection", async () => {
    const originalFetch = globalThis.fetch;
    const urls: string[] = [];
    let attempts = 0;
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input instanceof Request ? input.url : input);
      urls.push(url);
      attempts += 1;
      if (attempts === 1) throw new DOMException("timed out", "TimeoutError");
      return new Response(
        JSON.stringify({
          issuer: "https://zone.example.com",
          authorization_endpoint: "https://zone.example.com/authorize",
          token_endpoint: "https://zone.example.com/token",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as typeof fetch;
    try {
      const auth = interactive({
        resource: CALENDAR,
        clientId: "web-client",
        zoneUrl: "https://zone.example.com",
      });
      const start = () =>
        auth.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK });

      await expect(start()).rejects.toMatchObject({ name: "TimeoutError" });
      const started = await start();

      expect(started.challenge.url).toContain("https://zone.example.com/authorize");
      expect(urls.filter((u) => u.includes("/.well-known/oauth-authorization-server"))).toHaveLength(2);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it("begins the flow against the stable route for a configured client, with the resource list", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      clientId: "web-client",
      zoneUrl: "https://zone.example.com",
      requestScopes: ["calendar.read"],
      additionalResources: ["https://docs.example.com"],
      flow,
    });

    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });

    expect(flow.begins).toEqual([
      {
        clientId: "web-client",
        redirectUri: STABLE_ROUTE,
        resources: [CALENDAR, "https://docs.example.com"],
        scopes: ["calendar.read"],
      },
    ]);
    expect(started.challenge.url).toContain(
      "https://zone.example.com/authorize",
    );
    expect(started.resume).toEqual({
      state: STABLE_STATE,
      codeVerifier: "verifier-1",
      resources: [CALENDAR, "https://docs.example.com"],
      callbackUrl: STABLE_ROUTE,
      clientId: "web-client",
    });
    // A configured client is used as given; nothing is registered for it.
    expect(flow.registrations).toEqual([]);
    // eve journals the resume value, so it has to survive a JSON round trip.
    expect(JSON.parse(JSON.stringify(started.resume))).toEqual(started.resume);
  });

  it("completes the callback and hands eve the token", async () => {
    const flow = recordingFlow();
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({
      resource: CALENDAR,
      clientId: "web-client",
      clientSecret: "shh",
      zoneUrl: "https://zone.example.com",
      tokens,
      flow,
    });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });

    const result = await auth.completeAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
      resume: started.resume,
      callback: callback({ code: "auth-code", state: STABLE_STATE }),
    });

    expect(flow.completes).toEqual([
      {
        callbackParams: { code: "auth-code", state: STABLE_STATE },
        state: STABLE_STATE,
        codeVerifier: "verifier-1",
        clientId: "web-client",
        redirectUri: STABLE_ROUTE,
        clientSecret: "shh",
      },
    ]);
    expect(result.token).toBe("granted-token");
    expect(result.expiresAt).toBeGreaterThan(Date.now());

    // The settled grant is what makes the next step reuse it instead of parking.
    const reused = await auth.getToken({
      principal: userPrincipal(),
      connection,
    });
    expect(reused.token).toBe("granted-token");
  });

  it("re-parks a resume that never completed authorization", async () => {
    const flow = recordingFlow();
    const auth = interactive({ resource: CALENDAR, flow });

    await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });

    // The turn resumes with the begin step journaled but no callback settled.
    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
    expect(flow.completes).toEqual([]);
  });

  it("keeps a denied authorization from yielding a token", async () => {
    const flow = recordingFlow({
      completion: new AuthorizationDeniedError(
        "access_denied",
        "User denied the request",
      ),
    });
    const auth = interactive({ resource: CALENDAR, flow });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });

    await expect(
      auth.completeAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: CALLBACK,
        resume: started.resume,
        callback: callback({ error: "access_denied", state: "state-1" }),
      }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationFailedError",
      reason: FailureReason.ACCESS_DENIED,
      retryable: false,
    });

    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
  });

  it("rejects a callback whose state does not match the begin step", async () => {
    const flow = recordingFlow({ completion: new StateMismatchError() });
    const auth = interactive({ resource: CALENDAR, flow });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });

    await expect(
      auth.completeAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: CALLBACK,
        resume: started.resume,
        callback: callback({ code: "auth-code", state: "forged" }),
      }),
    ).rejects.toMatchObject({
      reason: FailureReason.INVALID_CALLBACK,
      retryable: false,
    });
  });

  it("rejects a callback that arrives with no journaled resume state", async () => {
    const flow = recordingFlow();
    const auth = interactive({ resource: CALENDAR, flow });

    await expect(
      auth.completeAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: CALLBACK,
        callback: callback({ code: "auth-code" }),
      }),
    ).rejects.toMatchObject({ reason: FailureReason.INVALID_CALLBACK });
    expect(flow.completes).toEqual([]);
  });

  it("keeps grants separate per principal", async () => {
    const auth = interactive({ resource: CALENDAR, flow: recordingFlow() });
    const started = await auth.startAuthorization({
      principal: userPrincipal("user-1"),
      connection,
      callbackUrl: CALLBACK,
    });
    await auth.completeAuthorization({
      principal: userPrincipal("user-1"),
      connection,
      callbackUrl: CALLBACK,
      resume: started.resume,
      callback: callback({ code: "auth-code", state: "state-1" }),
    });

    await expect(
      auth.getToken({ principal: userPrincipal("user-2"), connection }),
    ).rejects.toMatchObject({ name: "ConnectionAuthorizationRequiredError" });
  });

  it("drops a rejected credential when eve evicts it", async () => {
    const auth = interactive({ resource: CALENDAR, flow: recordingFlow() });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });
    await auth.completeAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
      resume: started.resume,
      callback: callback({ code: "auth-code", state: "state-1" }),
    });

    await auth.evict?.({ principal: userPrincipal(), connection });

    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
  });

  it("fails closed when authorization starts without a user principal", async () => {
    const auth = interactive({ resource: CALENDAR, flow: recordingFlow() });

    await expect(
      auth.startAuthorization({
        principal: appPrincipal(),
        connection,
        callbackUrl: CALLBACK,
      }),
    ).rejects.toMatchObject({ reason: FailureReason.PRINCIPAL_REQUIRED });
  });

  it("requires a zone URL unless a flow is injected", () => {
    expect(() => interactive({ resource: CALENDAR })).toThrow(
      AuthProviderConfigurationError,
    );
    expect(() => interactive({ resource: "", flow: recordingFlow() })).toThrow(
      AuthProviderConfigurationError,
    );
  });

  it("takes a zone URL alone, because the client is registered per attempt", () => {
    expect(() =>
      interactive({ resource: CALENDAR, zoneUrl: "https://zone.example.com" }),
    ).not.toThrow();
  });

  it("refuses a flow that can neither register a client nor be given one", () => {
    expect(() =>
      interactive({ resource: CALENDAR, flow: staticOnlyFlow() }),
    ).toThrow(AuthProviderConfigurationError);
    // The same flow is fine once a client is configured.
    expect(() =>
      interactive({
        resource: CALENDAR,
        clientId: "web-client",
        flow: staticOnlyFlow(),
      }),
    ).not.toThrow();
  });
});

/**
 * With no explicit or derived `clientId`, eve mints a new callback URL per
 * attempt, and RFC 9700 requires the server to match `redirect_uri` by exact
 * string comparison. These cover the arrangement that satisfies both (row 23):
 * each attempt registers a public client bound to its callback, and the code
 * is redeemed by that same client with no secret sent.
 */
describe("interactive per-attempt client registration", () => {
  it("registers a client bound to the callback URL of that attempt", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: "https://zone.example.com",
      connectionName: "Calendar",
      requestScopes: ["calendar.read"],
      flow,
    });

    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });

    expect(flow.registrations).toEqual([
      {
        redirectUri: CALLBACK,
        clientName: "Calendar",
        scopes: ["calendar.read"],
      },
    ]);
    // The authorization request runs as the client just registered for it.
    expect(flow.begins[0]?.clientId).toBe("attempt-client-1");
    expect(started.resume.clientId).toBe("attempt-client-1");
  });

  it("row 23: with no explicit or derived clientId, each attempt registers its own public client and callback", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: "https://zone.example.com",
      flow,
    });
    const second = `${CALLBACK}/attempt-2`;

    await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });
    await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: second,
    });

    expect(flow.registrations.map((entry) => entry.redirectUri)).toEqual([
      CALLBACK,
      second,
    ]);
    expect(flow.begins.map((entry) => entry.clientId)).toEqual([
      "attempt-client-1",
      "attempt-client-2",
    ]);
  });

  it("redeems the code as the client that made the request", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: "https://zone.example.com",
      flow,
    });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });

    // A second attempt registers a different client. The first callback must
    // still redeem as the client its own authorization request ran as.
    await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: `${CALLBACK}/attempt-2`,
    });

    const result = await auth.completeAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
      resume: started.resume,
      callback: callback({ code: "auth-code", state: "state-1" }),
    });

    expect(flow.completes[0]?.clientId).toBe("attempt-client-1");
    expect(flow.completes[0]?.redirectUri).toBe(CALLBACK);
    expect(result.token).toBe("granted-token");
  });

  it("journals no credential into eve's resume state", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: "https://zone.example.com",
      flow,
    });

    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });

    // The resume crosses a durable step boundary, so it must survive JSON and
    // must not carry a client secret.
    expect(JSON.parse(JSON.stringify(started.resume))).toEqual(started.resume);
    expect(Object.keys(started.resume).sort()).toEqual([
      "callbackUrl",
      "clientId",
      "codeVerifier",
      "resources",
      "state",
    ]);
  });

  it("abandons the attempt when the server issues a confidential client", async () => {
    const flow = recordingFlow({
      registration: {
        clientId: "attempt-client-1",
        clientSecret: "issued-secret",
      },
    });
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: "https://zone.example.com",
      flow,
    });

    await expect(
      auth.startAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: CALLBACK,
      }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationFailedError",
      reason: FailureReason.ACQUISITION_FAILED,
      retryable: false,
    });

    // Nothing proceeded, so the secret never reached a journaled resume.
    expect(flow.begins).toEqual([]);
  });

  it("surfaces a failed registration as a retryable authorization failure", async () => {
    const flow = recordingFlow({
      registration: new Error("registration endpoint returned 503"),
    });
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: "https://zone.example.com",
      flow,
    });

    await expect(
      auth.startAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: CALLBACK,
      }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationFailedError",
      reason: FailureReason.ACQUISITION_FAILED,
      retryable: true,
    });
  });

  it("sends no client secret for a registered client", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: "https://zone.example.com",
      flow,
    });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });

    await auth.completeAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
      resume: started.resume,
      callback: callback({ code: "auth-code", state: "state-1" }),
    });

    expect(flow.completes[0]).not.toHaveProperty("clientSecret");
  });
});

/**
 * A completed authorization is kept as a grant keyed by principal and
 * resource, refreshed silently while it holds a refresh token, and never shared
 * through a connection name.
 */
describe("interactive confidential client through the stable callback route", () => {
  const ATTEMPT = "https://agent.example.com/eve/v1/connections/docs/callback/attempt-1/token-1";
  const ROUTE = "https://agent.example.com/keycard/callback";

  it("row 47: registers nothing, sends the stable route as redirect_uri, and redeems and refreshes with the secret", async () => {
    const flow = recordingFlow({
      completion: {
        accessToken: "granted-token",
        tokenType: "Bearer",
        expiresIn: 30,
        refreshToken: "refresh-1",
      },
    });
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: "https://zone.example.com",
      clientId: "app-credential-1",
      clientSecret: "app-secret",
      tokens,
      flow,
    });

    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: ATTEMPT,
    });

    expect(flow.registrations).toEqual([]);
    expect(flow.begins).toEqual([
      { clientId: "app-credential-1", redirectUri: ROUTE, resources: [CALENDAR] },
    ]);
    // state is the flow's random value, then the attempt callback URL.
    expect(started.resume.state).toBe(encodeCallbackState("state-1", ATTEMPT));
    expect(new URL(started.challenge.url).searchParams.get("state")).toBe(started.resume.state);
    expect(started.resume.callbackUrl).toBe(ROUTE);
    expect(started.resume.clientId).toBe("app-credential-1");
    expect(Object.keys(started.resume).sort()).toEqual([
      "callbackUrl",
      "clientId",
      "codeVerifier",
      "resources",
      "state",
    ]);

    await auth.completeAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: ATTEMPT,
      resume: started.resume,
      callback: callback({ code: "auth-code", state: started.resume.state }),
    });
    expect(flow.completes).toEqual([
      {
        callbackParams: { code: "auth-code", state: started.resume.state },
        state: started.resume.state,
        codeVerifier: "verifier-1",
        clientId: "app-credential-1",
        redirectUri: ROUTE,
        clientSecret: "app-secret",
      },
    ]);
    expect((await tokens.list(PRINCIPAL_KEY))[0]?.clientId).toBe("app-credential-1");

    // The grant expires in 30 s, inside the refresh skew, so the next getToken refreshes.
    const result = await auth.getToken({ principal: userPrincipal(), connection });
    expect(result.token).toBe("refreshed-token");
    expect(flow.refreshes).toEqual([
      {
        refreshToken: "refresh-1",
        clientId: "app-credential-1",
        resources: [CALENDAR],
        clientSecret: "app-secret",
      },
    ]);
  });

  it("row 47: a mismatched state is still rejected on the confidential path", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: "https://zone.example.com",
      clientId: "app-credential-1",
      clientSecret: "app-secret",
      flow,
    });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: ATTEMPT,
    });
    flow.completes.length = 0;
    const realFlow = recordingFlow();
    const strict = interactive({
      resource: CALENDAR,
      connectionName: "Strict",
      clientId: "app-credential-1",
      clientSecret: "app-secret",
      flow: {
        ...realFlow,
        async complete(options) {
          if (options.callbackParams.state !== options.state) {
            throw new StateMismatchError("state mismatch");
          }
          return realFlow.complete(options);
        },
      },
    });
    await expect(
      strict.completeAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: ATTEMPT,
        resume: started.resume,
        callback: callback({ code: "auth-code", state: "state-1" }),
      }),
    ).rejects.toMatchObject({ reason: FailureReason.INVALID_CALLBACK });
  });

  it("row 49: with no explicit or derived clientId, the per-attempt path is byte-for-byte unchanged", async () => {
    const run = async (): Promise<unknown> => {
      resetInteractiveDefinitions();
      const flow = recordingFlow({
        completion: {
          accessToken: "granted-token",
          tokenType: "Bearer",
          expiresIn: 30,
          refreshToken: "refresh-1",
        },
      });
      const auth = interactive({
        resource: CALENDAR,
        zoneUrl: "https://zone.example.com",
        connectionName: "Calendar",
        requestScopes: ["calendar.read"],
        flow,
      });
      const started = await auth.startAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: ATTEMPT,
      });
      await auth.completeAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: ATTEMPT,
        resume: started.resume,
        callback: callback({ code: "auth-code", state: "state-1" }),
      });
      await auth.getToken({ principal: userPrincipal(), connection });
      return JSON.parse(
        JSON.stringify({
          challenge: started.challenge,
          resume: started.resume,
          registrations: flow.registrations,
          begins: flow.begins,
          completes: flow.completes,
          refreshes: flow.refreshes,
        }),
      );
    };

    const observed = await run();
    // The record rows 23, 24 and 26 pin, spelled out rather than derived.
    expect(observed).toEqual({
      challenge: {
        url: `https://zone.example.com/authorize?state=state-1&redirect_uri=${ATTEMPT}`,
        displayName: "Calendar",
      },
      resume: {
        state: "state-1",
        codeVerifier: "verifier-1",
        resources: [CALENDAR],
        callbackUrl: ATTEMPT,
        clientId: "attempt-client-1",
      },
      registrations: [
        { redirectUri: ATTEMPT, clientName: "Calendar", scopes: ["calendar.read"] },
      ],
      begins: [
        {
          clientId: "attempt-client-1",
          redirectUri: ATTEMPT,
          resources: [CALENDAR],
          scopes: ["calendar.read"],
        },
      ],
      completes: [
        {
          callbackParams: { code: "auth-code", state: "state-1" },
          state: "state-1",
          codeVerifier: "verifier-1",
          clientId: "attempt-client-1",
          redirectUri: ATTEMPT,
        },
      ],
      refreshes: [
        {
          refreshToken: "refresh-1",
          clientId: "attempt-client-1",
          resources: [CALENDAR],
          scopes: ["calendar.read"],
        },
      ],
    });
  });

  it("row 50: applicationCredential and clientSecret are mutually exclusive, and clientSecret or a non-WorkloadIdentity credential requires clientId", () => {
    const workloadCredential = new WorkloadIdentity(() => "platform-token", {
      clientId: "app-credential-1",
    });
    const secretCredential = new ClientSecret("app-credential-1", "app-secret");
    expect(() =>
      interactive({
        resource: CALENDAR,
        flow: staticOnlyFlow(),
        clientId: "app-credential-1",
        applicationCredential: workloadCredential,
        clientSecret: "app-secret",
      }),
    ).toThrow(AuthProviderConfigurationError);
    expect(() =>
      interactive({
        resource: CALENDAR,
        flow: staticOnlyFlow(),
        clientId: "app-credential-1",
        applicationCredential: workloadCredential,
        clientSecret: "app-secret",
      }),
    ).toThrow(/applicationCredential or clientSecret, not both/);
    expect(() =>
      interactive({
        resource: CALENDAR,
        flow: staticOnlyFlow(),
        applicationCredential: secretCredential,
      }),
    ).toThrow(AuthProviderConfigurationError);
    expect(() =>
      interactive({
        resource: CALENDAR,
        flow: staticOnlyFlow(),
        applicationCredential: secretCredential,
      }),
    ).toThrow(/applicationCredential requires clientId/);
    expect(() =>
      interactive({
        resource: CALENDAR,
        flow: staticOnlyFlow(),
        applicationCredential: workloadCredential,
      }),
    ).not.toThrow();
    // The accepted definition took the default connection name.
    resetInteractiveDefinitions();
    expect(() =>
      interactive({
        resource: CALENDAR,
        flow: staticOnlyFlow(),
        clientId: "app-credential-1",
        applicationCredential: workloadCredential,
      }),
    ).not.toThrow();
    resetInteractiveDefinitions();
    expect(() =>
      interactive({
        resource: CALENDAR,
        zoneUrl: "https://zone.example.com",
        clientSecret: "app-secret",
        flow: recordingFlow(),
      }),
    ).toThrow(AuthProviderConfigurationError);
    expect(() =>
      interactive({
        resource: CALENDAR,
        zoneUrl: "https://zone.example.com",
        clientSecret: "app-secret",
        flow: recordingFlow(),
      }),
    ).toThrow(/clientSecret requires clientId/);
  });
});

describe("interactive grant lifecycle", () => {
  it("serves later steps from the stored grant without a second sign-in", async () => {
    const flow = recordingFlow();
    const auth = interactive({ resource: CALENDAR, flow });
    await authorize(auth);

    const first = await auth.getToken({
      principal: userPrincipal(),
      connection,
    });
    const second = await auth.getToken({
      principal: userPrincipal(),
      connection,
    });

    expect(first.token).toBe("granted-token");
    expect(second.token).toBe("granted-token");
    expect(flow.begins).toHaveLength(1);
    expect(flow.refreshes).toEqual([]);
  });

  it("finds the grant from a second definition over the same injected store", async () => {
    const tokens = memoryAuthorizedTokenStore();
    const first = interactive({
      resource: CALENDAR,
      connectionName: "Calendar A",
      tokens,
      flow: recordingFlow(),
    });
    await authorize(first);

    // A second process plugging the same durable store: a fresh definition,
    // fresh flow, nothing in memory but the store.
    const flow = recordingFlow();
    const second = interactive({
      resource: CALENDAR,
      connectionName: "Calendar B",
      tokens,
      flow,
    });

    const result = await second.getToken({
      principal: userPrincipal(),
      connection,
    });
    expect(result.token).toBe("granted-token");
    expect(flow.begins).toEqual([]);
  });

  it("refreshes a near-expiry grant silently and stores the rotated pair", async () => {
    const flow = recordingFlow({
      completion: {
        accessToken: "granted-token",
        tokenType: "Bearer",
        expiresIn: 30,
        refreshToken: "refresh-1",
        scope: "calendar.read",
      },
    });
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({
      resource: CALENDAR,
      requestScopes: ["calendar.read"],
      tokens,
      flow,
    });
    await authorize(auth);

    const result = await auth.getToken({
      principal: userPrincipal(),
      connection,
    });

    expect(result.token).toBe("refreshed-token");
    expect(flow.refreshes).toEqual([
      {
        refreshToken: "refresh-1",
        clientId: "attempt-client-1",
        resources: [CALENDAR],
        scopes: ["calendar.read"],
      },
    ]);
    expect(flow.refreshes[0]).not.toHaveProperty("clientSecret");
    expect(flow.begins).toHaveLength(1);

    const held = await tokens.list(PRINCIPAL_KEY);
    expect(held).toHaveLength(1);
    expect(held[0]).toMatchObject({
      accessToken: "refreshed-token",
      refreshToken: "rotated-refresh",
      clientId: "attempt-client-1",
    });
    expect(held[0]?.expiresAt).toBeGreaterThan(Date.now() + 60_000);
  });

  it("removes the grant and parks when the zone refuses the refresh", async () => {
    const flow = recordingFlow({
      completion: {
        accessToken: "granted-token",
        tokenType: "Bearer",
        expiresIn: 30,
        refreshToken: "refresh-1",
      },
      refresh: new RefreshGrantError("invalid_grant", "refresh token revoked", {
        retryable: false,
        status: 400,
      }),
    });
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({ resource: CALENDAR, tokens, flow });
    await authorize(auth);

    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
      connectionName: CALENDAR,
    });
    expect(await tokens.list(PRINCIPAL_KEY)).toEqual([]);

    // The next completed authorization stores a fresh grant.
    const recovered = recordingFlow();
    const again = interactive({
      resource: CALENDAR,
      connectionName: "Calendar again",
      tokens,
      flow: recovered,
    });
    await authorize(again);
    const result = await again.getToken({
      principal: userPrincipal(),
      connection,
    });
    expect(result.token).toBe("granted-token");
  });

  it("row 27a: deletes a grant held by a different client and parks on invalid_client", async () => {
    const flow = recordingFlow({
      refresh: new RefreshGrantError("invalid_client", "client not found", {
        retryable: false,
        status: 401,
      }),
    });
    const tokens = memoryAuthorizedTokenStore();
    await tokens.put(PRINCIPAL_KEY, {
      id: "grant-1",
      clientId: "old-client",
      accessToken: "granted-token",
      expiresAt: Date.now() + 30_000,
      refreshToken: "refresh-1",
      resources: [CALENDAR],
      scopes: [],
    });
    const auth = interactive({
      resource: CALENDAR,
      clientId: "current-client",
      clientSecret: "app-secret",
      tokens,
      flow,
    });

    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
      connectionName: CALENDAR,
    });
    expect(flow.refreshes).toEqual([
      { clientId: "old-client", refreshToken: "refresh-1", resources: [CALENDAR] },
    ]);
    expect(await tokens.list(PRINCIPAL_KEY)).toEqual([]);
  });

  it.each([429, 503])(
    "keeps a grant held by a different client on HTTP %i with invalid_client",
    async (status) => {
      const flow = recordingFlow({
        refresh: new RefreshGrantError("invalid_client", "refresh unavailable", {
          retryable: true,
          status,
        }),
      });
      const tokens = memoryAuthorizedTokenStore();
      const grant = {
        id: "grant-1",
        clientId: "old-client",
        accessToken: "granted-token",
        expiresAt: Date.now() + 30_000,
        refreshToken: "refresh-1",
        resources: [CALENDAR],
        scopes: [],
      };
      await tokens.put(PRINCIPAL_KEY, grant);
      const auth = interactive({
        resource: CALENDAR,
        clientId: "current-client",
        tokens,
        flow,
      });

      await expect(
        auth.getToken({ principal: userPrincipal(), connection }),
      ).rejects.toMatchObject({
        name: "ConnectionAuthorizationFailedError",
        reason: FailureReason.ACQUISITION_FAILED,
        retryable: true,
      });
      expect(await tokens.list(PRINCIPAL_KEY)).toEqual([grant]);
    },
  );

  it("row 27b: keeps the configured client's grant and fails on invalid_client", async () => {
    const flow = recordingFlow({
      completion: {
        accessToken: "granted-token",
        tokenType: "Bearer",
        expiresIn: 30,
        refreshToken: "refresh-1",
      },
      refresh: new RefreshGrantError("invalid_client", "invalid client secret", {
        retryable: false,
        status: 401,
      }),
    });
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({
      resource: CALENDAR,
      clientId: "current-client",
      clientSecret: "app-secret",
      tokens,
      flow,
    });
    await authorize(auth);
    const held = await tokens.list(PRINCIPAL_KEY);

    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationFailedError",
      reason: FailureReason.ACQUISITION_FAILED,
      retryable: false,
    });
    expect(flow.refreshes).toEqual([
      {
        clientId: "current-client",
        clientSecret: "app-secret",
        refreshToken: "refresh-1",
        resources: [CALENDAR],
      },
    ]);
    expect(await tokens.list(PRINCIPAL_KEY)).toEqual(held);
  });

  it("surfaces a failed refresh with the zone's retryability", async () => {
    const flow = recordingFlow({
      completion: {
        accessToken: "granted-token",
        tokenType: "Bearer",
        expiresIn: 30,
        refreshToken: "refresh-1",
      },
      refresh: new RefreshGrantError("invalid_response", "HTTP 503", {
        retryable: true,
        status: 503,
      }),
    });
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({ resource: CALENDAR, tokens, flow });
    await authorize(auth);

    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationFailedError",
      reason: FailureReason.ACQUISITION_FAILED,
      retryable: true,
    });
    // A transient failure keeps the grant for the next attempt.
    expect(await tokens.list(PRINCIPAL_KEY)).toHaveLength(1);
  });

  it("refreshes a grant whose access token already expired instead of dropping it", async () => {
    // The durable-store case: the user comes back after the access token
    // expired, and the refresh token is what keeps them signed in.
    const flow = recordingFlow({
      completion: {
        accessToken: "granted-token",
        tokenType: "Bearer",
        expiresIn: -1,
        refreshToken: "refresh-1",
      },
    });
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({ resource: CALENDAR, tokens, flow });
    await authorize(auth);

    // The store keeps the expired grant because it still holds a refresh token.
    expect(await tokens.list(PRINCIPAL_KEY)).toHaveLength(1);

    const result = await auth.getToken({
      principal: userPrincipal(),
      connection,
    });

    expect(result.token).toBe("refreshed-token");
    expect(flow.refreshes).toHaveLength(1);
    expect(flow.refreshes[0]?.refreshToken).toBe("refresh-1");
    expect(flow.begins).toHaveLength(1);
    const held = await tokens.list(PRINCIPAL_KEY);
    expect(held).toHaveLength(1);
    expect(held[0]).toMatchObject({
      accessToken: "refreshed-token",
      refreshToken: "rotated-refresh",
    });
  });

  it("keeps a grant another step already rotated when its own refresh is refused", async () => {
    const tokens = memoryAuthorizedTokenStore();
    const base = recordingFlow({
      completion: {
        accessToken: "granted-token",
        tokenType: "Bearer",
        expiresIn: 30,
        refreshToken: "refresh-1",
      },
    });
    const flow = {
      ...base,
      async refresh(refreshOptions: RefreshAuthorizationOptions): Promise<TokenResponse> {
        base.refreshes.push(refreshOptions);
        // Another step rotated the grant between our list and our refresh.
        const [stored] = await tokens.list(PRINCIPAL_KEY);
        await tokens.put(PRINCIPAL_KEY, {
          ...stored!,
          accessToken: "elsewhere-token",
          refreshToken: "rotated-elsewhere",
          expiresAt: Date.now() + 900_000,
        });
        throw new RefreshGrantError("invalid_grant", "refresh token already used", {
          retryable: false,
          status: 400,
        });
      },
    };
    const auth = interactive({ resource: CALENDAR, tokens, flow });
    await authorize(auth);

    const result = await auth.getToken({
      principal: userPrincipal(),
      connection,
    });

    expect(result.token).toBe("elsewhere-token");
    const held = await tokens.list(PRINCIPAL_KEY);
    expect(held).toHaveLength(1);
    expect(held[0]?.refreshToken).toBe("rotated-elsewhere");
  });


  it("parks on expiry when the grant holds no refresh token", async () => {
    const flow = recordingFlow({
      completion: {
        accessToken: "granted-token",
        tokenType: "Bearer",
        expiresIn: -1,
      },
    });
    const auth = interactive({ resource: CALENDAR, flow });
    await authorize(auth);

    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
    expect(flow.refreshes).toEqual([]);
  });

  it("rejects two definitions sharing a connectionName at definition time", () => {
    interactive({
      resource: CALENDAR,
      connectionName: "Calendar",
      flow: recordingFlow(),
    });

    expect(() =>
      interactive({
        resource: "https://other.example.com",
        connectionName: "Calendar",
        flow: recordingFlow(),
      }),
    ).toThrow(AuthProviderConfigurationError);
  });

  it("keeps grants for different resources apart, evict included", async () => {
    const tokens = memoryAuthorizedTokenStore();
    const calendar = interactive({
      resource: CALENDAR,
      connectionName: "Calendar",
      tokens,
      flow: recordingFlow(),
    });
    const docs = interactive({
      resource: "https://docs.example.com",
      connectionName: "Docs",
      tokens,
      flow: recordingFlow({
        completion: {
          accessToken: "docs-token",
          tokenType: "Bearer",
          expiresIn: 900,
        },
      }),
    });
    await authorize(calendar);
    await authorize(docs);

    expect(
      (await calendar.getToken({ principal: userPrincipal(), connection }))
        .token,
    ).toBe("granted-token");
    expect(
      (await docs.getToken({ principal: userPrincipal(), connection })).token,
    ).toBe("docs-token");

    await calendar.evict?.({ principal: userPrincipal(), connection });

    await expect(
      calendar.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
    expect(
      (await docs.getToken({ principal: userPrincipal(), connection })).token,
    ).toBe("docs-token");
  });

  it("serves a covered connection from a grant obtained with additionalResources", async () => {
    const tokens = memoryAuthorizedTokenStore();
    const calendar = interactive({
      resource: CALENDAR,
      connectionName: "Calendar",
      additionalResources: ["https://docs.example.com"],
      tokens,
      flow: recordingFlow(),
    });
    const docsFlow = recordingFlow();
    const docs = interactive({
      resource: "https://docs.example.com",
      connectionName: "Docs",
      tokens,
      flow: docsFlow,
    });
    await authorize(calendar);

    const result = await docs.getToken({
      principal: userPrincipal(),
      connection,
    });
    expect(result.token).toBe("granted-token");
    expect(docsFlow.begins).toEqual([]);
  });

  it("does not reuse a grant whose scopes fall short of the connection's", async () => {
    const tokens = memoryAuthorizedTokenStore();
    const reader = interactive({
      resource: CALENDAR,
      connectionName: "Reader",
      tokens,
      flow: recordingFlow(),
    });
    const writer = interactive({
      resource: CALENDAR,
      connectionName: "Writer",
      requestScopes: ["calendar.write"],
      tokens,
      flow: recordingFlow(),
    });
    await authorize(reader);

    await expect(
      writer.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({
      name: "ConnectionAuthorizationRequiredError",
    });
  });
});

describe("interactive sign-in identity check", () => {
  /** Fails the error if any identifier from either side leaked into it. */
  function expectNamesNoAccount(error: unknown): void {
    expect(error).toBeInstanceOf(AuthorizationFailedError);
    const failure = error as AuthorizationFailedError;
    expect(failure.message).not.toContain(ZONE_USER);
    expect(failure.message).not.toContain(OTHER_ZONE_USER);
    expect(failure.cause).toBeUndefined();
  }

  async function failureOf(promise: Promise<unknown>): Promise<AuthorizationFailedError> {
    try {
      await promise;
    } catch (error) {
      expect(error).toBeInstanceOf(AuthorizationFailedError);
      return error as AuthorizationFailedError;
    }
    throw new Error("expected the call to fail");
  }

  it("row 24: journals no expected subject into the resume state", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      flow,
      expectedSubject: () => ZONE_USER,
    });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });
    expect(Object.keys(started.resume).sort()).toEqual(
      ["callbackUrl", "clientId", "codeVerifier", "resources", "state"],
    );
    expect(JSON.stringify(started.resume)).not.toContain(ZONE_USER);
  });

  it("row 31: issues no link and registers no client when the expected subject is unknown", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      flow,
      expectedSubject: () => undefined,
    });
    const failure = await failureOf(
      auth.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK }),
    );
    expect(failure.reason).toBe(FailureReason.IDENTITY_UNVERIFIABLE);
    expect(failure.retryable).toBe(false);
    expect(flow.registrations).toEqual([]);
    expect(flow.begins).toEqual([]);

    // Whitespace is nothing, too.
    const blank = interactive({
      resource: CALENDAR,
      connectionName: "Blank",
      flow,
      expectedSubject: () => "   ",
    });
    const blankFailure = await failureOf(
      blank.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK }),
    );
    expect(blankFailure.reason).toBe(FailureReason.IDENTITY_UNVERIFIABLE);
    expect(flow.begins).toEqual([]);
  });

  it("row 31 (throw): a failing lookup before the link is retryable", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      flow,
      expectedSubject: async () => {
        throw new Error(`directory lookup failed for ${ZONE_USER}`);
      },
    });
    const failure = await failureOf(
      auth.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK }),
    );
    expect(failure.reason).toBe(FailureReason.IDENTITY_UNVERIFIABLE);
    expect(failure.retryable).toBe(true);
    expectNamesNoAccount(failure);
    expect(flow.begins).toEqual([]);
  });

  it("row 32: requests openid alongside requestScopes, once", async () => {
    const flow = recordingFlow();
    const auth = interactive({
      resource: CALENDAR,
      requestScopes: ["calendar.read"],
      flow,
      expectedSubject: () => ZONE_USER,
    });
    await auth.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK });
    expect(flow.begins[0]?.scopes).toEqual(["calendar.read", "openid"]);
    expect(flow.registrations[0]?.scopes).toEqual(["calendar.read", "openid"]);

    const listed = interactive({
      resource: CALENDAR,
      connectionName: "Listed",
      requestScopes: ["openid", "calendar.read"],
      flow,
      expectedSubject: () => ZONE_USER,
    });
    await listed.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK });
    expect(flow.begins[1]?.scopes).toEqual(["openid", "calendar.read"]);

    const unchecked = interactive({
      resource: CALENDAR,
      connectionName: "Unchecked",
      requestScopes: ["calendar.read"],
      flow,
    });
    await unchecked.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK });
    expect(flow.begins[2]?.scopes).toEqual(["calendar.read"]);
  });

  it("row 33: stores nothing when UserInfo names a different user", async () => {
    const flow = recordingFlow({
      userinfo: { sub: OTHER_ZONE_USER, claims: { sub: OTHER_ZONE_USER, email: "other@example.com" } },
    });
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({
      resource: CALENDAR,
      tokens,
      flow,
      expectedSubject: () => ZONE_USER,
    });
    const failure = await failureOf(authorize(auth));
    expect(failure.reason).toBe(FailureReason.IDENTITY_MISMATCH);
    expect(failure.retryable).toBe(false);
    expectNamesNoAccount(failure);
    expect(failure.message).not.toContain("other@example.com");
    expect(flow.userinfos).toEqual(["granted-token"]);
    expect(await tokens.list(PRINCIPAL_KEY)).toEqual([]);
    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({ name: "ConnectionAuthorizationRequiredError" });
  });

  it("row 33: compares sub exactly, with no case folding", async () => {
    const flow = recordingFlow({
      userinfo: { sub: ZONE_USER.toUpperCase(), claims: { sub: ZONE_USER.toUpperCase() } },
    });
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({ resource: CALENDAR, tokens, flow, expectedSubject: () => ZONE_USER });
    const failure = await failureOf(authorize(auth));
    expect(failure.reason).toBe(FailureReason.IDENTITY_MISMATCH);
    expect(await tokens.list(PRINCIPAL_KEY)).toEqual([]);
  });

  it("row 34: stores nothing when the identity cannot be verified after redemption", async () => {
    const cases: Array<{
      name: string;
      userinfo?: Error | UserInfoResponse;
      afterStart?: () => string | undefined;
    }> = [
      { name: "resolver returns nothing", afterStart: () => undefined },
      {
        name: "resolver throws",
        afterStart: () => {
          throw new Error(`lookup failed for ${ZONE_USER}`);
        },
      },
      { name: "UserInfo fails", userinfo: new Error("userinfo 500") },
      { name: "UserInfo answers without sub", userinfo: { sub: "", claims: {} } },
    ];
    for (const [index, testCase] of cases.entries()) {
      const flow = recordingFlow(
        testCase.userinfo !== undefined ? { userinfo: testCase.userinfo } : {},
      );
      const tokens = memoryAuthorizedTokenStore();
      let started = false;
      const auth = interactive({
        resource: CALENDAR,
        connectionName: `Case ${index}`,
        tokens,
        flow,
        expectedSubject: () => {
          if (started && testCase.afterStart) return testCase.afterStart();
          return ZONE_USER;
        },
      });
      const begun = await auth.startAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: CALLBACK,
      });
      started = true;
      const failure = await failureOf(
        auth.completeAuthorization({
          principal: userPrincipal(),
          connection,
          callbackUrl: CALLBACK,
          resume: begun.resume,
          callback: callback({ code: "auth-code", state: "state-1" }),
        }),
      );
      expect([testCase.name, failure.reason]).toEqual([testCase.name, FailureReason.IDENTITY_UNVERIFIABLE]);
      expect([testCase.name, failure.retryable]).toEqual([testCase.name, false]);
      expectNamesNoAccount(failure);
      expect(flow.completes).toHaveLength(1);
      expect(await tokens.list(PRINCIPAL_KEY)).toEqual([]);
    }
  });

  it("row 35: a refresh keeps the verified subject and asks UserInfo nothing", async () => {
    const flow = recordingFlow({
      completion: {
        accessToken: "granted-token",
        tokenType: "Bearer",
        expiresIn: 30,
        refreshToken: "refresh-1",
      },
    });
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({
      resource: CALENDAR,
      requestScopes: ["calendar.read"],
      tokens,
      flow,
      expectedSubject: () => ZONE_USER,
    });
    await authorize(auth);
    expect(flow.userinfos).toEqual(["granted-token"]);

    const result = await auth.getToken({ principal: userPrincipal(), connection });
    expect(result.token).toBe("refreshed-token");
    // The refresh asks for what the grant was issued with, openid included.
    expect(flow.refreshes[0]?.scopes).toEqual(["calendar.read", "openid"]);
    expect(flow.userinfos).toEqual(["granted-token"]);
    const held = await tokens.list(PRINCIPAL_KEY);
    expect(held).toHaveLength(1);
    expect(held[0]).toMatchObject({
      accessToken: "refreshed-token",
      refreshToken: "rotated-refresh",
      subject: ZONE_USER,
    });
  });

  it("row 36: serves a checking definition only a grant verified for its subject, deleting nothing", async () => {
    const tokens = memoryAuthorizedTokenStore();
    const checkedForOther = interactive({
      resource: CALENDAR,
      connectionName: "Checked for other",
      tokens,
      flow: recordingFlow({
        userinfo: { sub: OTHER_ZONE_USER, claims: { sub: OTHER_ZONE_USER } },
      }),
      expectedSubject: () => OTHER_ZONE_USER,
    });
    await authorize(checkedForOther);
    const unchecked = interactive({
      resource: CALENDAR,
      connectionName: "Unchecked",
      tokens,
      flow: recordingFlow({
        completion: { accessToken: "unchecked-token", tokenType: "Bearer", expiresIn: 900 },
      }),
    });
    await authorize(unchecked);
    expect(await tokens.list(PRINCIPAL_KEY)).toHaveLength(2);

    const checking = interactive({
      resource: CALENDAR,
      connectionName: "Checking",
      tokens,
      flow: recordingFlow(),
      expectedSubject: () => ZONE_USER,
    });
    await expect(
      checking.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({ name: "ConnectionAuthorizationRequiredError" });
    expect(await tokens.list(PRINCIPAL_KEY)).toHaveLength(2);

    // The definition with no check is served the checked grant once it is the
    // only one left.
    const uncheckedGrant = (await tokens.list(PRINCIPAL_KEY)).find(
      (grant) => grant.subject === undefined,
    );
    expect(uncheckedGrant).toBeDefined();
    await tokens.remove(PRINCIPAL_KEY, uncheckedGrant!.id);
    const served = await unchecked.getToken({ principal: userPrincipal(), connection });
    expect(served.token).toBe("granted-token");

    // The grant checked for OTHER_ZONE_USER is served to a definition expecting it.
    const matching = interactive({
      resource: CALENDAR,
      connectionName: "Matching",
      tokens,
      flow: recordingFlow(),
      expectedSubject: () => OTHER_ZONE_USER,
    });
    const match = await matching.getToken({ principal: userPrincipal(), connection });
    expect(match.token).toBe("granted-token");
  });

  it("row 37: insufficient_authorization on refresh removes the grant and parks", async () => {
    for (const check of [true, false]) {
      const flow = recordingFlow({
        completion: {
          accessToken: "granted-token",
          tokenType: "Bearer",
          expiresIn: 30,
          refreshToken: "refresh-1",
        },
        refresh: new RefreshGrantError(
          "insufficient_authorization",
          "refresh token subject no longer resolves to a user",
          { retryable: false, status: 400 },
        ),
      });
      const tokens = memoryAuthorizedTokenStore();
      const auth = interactive({
        resource: CALENDAR,
        connectionName: check ? "Checked" : "Unchecked",
        tokens,
        flow,
        ...(check ? { expectedSubject: () => ZONE_USER } : {}),
      });
      await authorize(auth);
      await expect(
        auth.getToken({ principal: userPrincipal(), connection }),
      ).rejects.toMatchObject({ name: "ConnectionAuthorizationRequiredError" });
      expect(await tokens.list(PRINCIPAL_KEY)).toEqual([]);
    }
  });

  it("row 38: prompt=login appears exactly once, replacing the flow's own prompt", async () => {
    const flow = recordingFlow();
    const base = flow.begin.bind(flow);
    flow.begin = async (beginOptions) => {
      const redirect = await base(beginOptions);
      return { ...redirect, url: `${redirect.url}&prompt=consent` };
    };
    for (const check of [true, false]) {
      const auth = interactive({
        resource: CALENDAR,
        connectionName: check ? "Checked" : "Unchecked",
        flow,
        prompt: "login",
        ...(check ? { expectedSubject: () => ZONE_USER } : {}),
      });
      const started = await auth.startAuthorization({
        principal: userPrincipal(),
        connection,
        callbackUrl: CALLBACK,
      });
      const url = new URL(started.challenge.url);
      expect(url.searchParams.getAll("prompt")).toEqual(["login"]);
      expect(url.searchParams.get("state")).toBe("state-1");
    }

    const plain = interactive({ resource: CALENDAR, connectionName: "Plain", flow });
    const started = await plain.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });
    expect(new URL(started.challenge.url).searchParams.getAll("prompt")).toEqual(["consent"]);
  });

  it("row 39: getToken with a lookup that throws is retryable and keeps the grant; nothing matches and parks", async () => {
    const flow = recordingFlow();
    const tokens = memoryAuthorizedTokenStore();
    let mode: "ok" | "throw" | "nothing" = "ok";
    const auth = interactive({
      resource: CALENDAR,
      tokens,
      flow,
      expectedSubject: () => {
        if (mode === "throw") throw new Error(`lookup failed for ${ZONE_USER}`);
        return mode === "ok" ? ZONE_USER : undefined;
      },
    });
    await authorize(auth);
    expect((await auth.getToken({ principal: userPrincipal(), connection })).token).toBe("granted-token");

    mode = "throw";
    const failure = await failureOf(auth.getToken({ principal: userPrincipal(), connection }));
    expect(failure.reason).toBe(FailureReason.IDENTITY_UNVERIFIABLE);
    expect(failure.retryable).toBe(true);
    expectNamesNoAccount(failure);
    expect(await tokens.list(PRINCIPAL_KEY)).toHaveLength(1);

    mode = "nothing";
    await expect(
      auth.getToken({ principal: userPrincipal(), connection }),
    ).rejects.toMatchObject({ name: "ConnectionAuthorizationRequiredError" });
    expect(await tokens.list(PRINCIPAL_KEY)).toHaveLength(1);
    const start = await failureOf(
      auth.startAuthorization({ principal: userPrincipal(), connection, callbackUrl: CALLBACK }),
    );
    expect(start.reason).toBe(FailureReason.IDENTITY_UNVERIFIABLE);
    expect(start.retryable).toBe(false);
    expect(flow.begins).toHaveLength(1);
  });

  it("rejects a prompt other than login at definition time", () => {
    expect(() =>
      interactive({
        resource: CALENDAR,
        flow: recordingFlow(),
        prompt: "consent" as unknown as "login",
      }),
    ).toThrow(AuthProviderConfigurationError);
  });

  it("rejects expectedSubject with a flow that has no userinfo at definition time", () => {
    const { begin, complete, register } = recordingFlow();
    expect(() =>
      interactive({
        resource: CALENDAR,
        flow: { begin, complete, register },
        expectedSubject: () => ZONE_USER,
      }),
    ).toThrow(AuthProviderConfigurationError);
    // The same flow is fine without the check.
    expect(() =>
      interactive({ resource: CALENDAR, connectionName: "No check", flow: { begin, complete, register } }),
    ).not.toThrow();
  });
});

describe("interactive zone flow", () => {
  const ZONE = "https://zone.example.com";
  let originalFetch: typeof fetch;
  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("discovers the zone once across begin, complete, and userinfo", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    globalThis.fetch = jest.fn(async (input: unknown, init?: unknown) => {
      const url = String(input);
      calls.push({ url, init: init as RequestInit | undefined });
      const json = (body: unknown) =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      if (url.includes("/.well-known/")) {
        return json({
          issuer: ZONE,
          authorization_endpoint: `${ZONE}/authorize`,
          token_endpoint: `${ZONE}/token`,
          userinfo_endpoint: `${ZONE}/userinfo`,
        });
      }
      if (url === `${ZONE}/token`) {
        return json({ access_token: "zone-token", token_type: "Bearer", expires_in: 900 });
      }
      if (url === `${ZONE}/userinfo`) {
        return json({ sub: ZONE_USER, email: "user@example.com" });
      }
      throw new Error(`unexpected request ${url}`);
    }) as unknown as typeof fetch;

    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: ZONE,
      clientId: "static-client",
      expectedSubject: () => ZONE_USER,
    });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
    });
    expect(new URL(started.challenge.url).searchParams.get("scope")).toContain("openid");
    const result = await auth.completeAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: CALLBACK,
      resume: started.resume,
      callback: callback({ code: "auth-code", state: started.resume.state }),
    });
    expect(result.token).toBe("zone-token");

    const discoveries = calls.filter((call) => call.url.includes("/.well-known/"));
    expect(discoveries).toHaveLength(1);
    const userinfo = calls.find((call) => call.url === `${ZONE}/userinfo`);
    const headers = userinfo?.init?.headers as Record<string, string>;
    expect(headers["Authorization"]).toBe("Bearer zone-token");
    expect(calls.map((call) => new URL(call.url).pathname)).toEqual([
      "/.well-known/oauth-authorization-server",
      "/token",
      "/userinfo",
    ]);
  });
});

/**
 * Sign-in as an Application whose credential is a v2 token credential
 * (Vercel OIDC): the definition's `applicationCredential` authenticates the
 * redeem and every refresh, and the wire carries the credential's own
 * `client_id` and a fresh assertion each time.
 */
describe("interactive confidential client with an applicationCredential", () => {
  const ZONE = "https://zone.example.com";
  const ATTEMPT = "https://agent.example.com/eve/v1/connections/docs/callback/attempt-1/token-1";
  const ROUTE = "https://agent.example.com/keycard/callback";
  const CREDENTIAL_ID = "v2-token-credential-1";
  let originalFetch: typeof fetch;
  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  /** A zone that records each request and issues a short-lived refreshable grant. */
  function zone(): Array<{ url: string; init?: RequestInit }> {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    let tokens = 0;
    globalThis.fetch = jest.fn(async (input: unknown, init?: unknown) => {
      const url = String(input);
      calls.push({ url, init: init as RequestInit | undefined });
      const json = (body: unknown) =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      if (url.includes("/.well-known/")) {
        return json({
          issuer: ZONE,
          authorization_endpoint: `${ZONE}/authorize`,
          token_endpoint: `${ZONE}/token`,
          registration_endpoint: `${ZONE}/register`,
        });
      }
      if (url === `${ZONE}/token`) {
        tokens += 1;
        // 30 s is inside the refresh skew, so the next getToken refreshes.
        return json({
          access_token: `zone-token-${tokens}`,
          token_type: "Bearer",
          expires_in: 30,
          refresh_token: `refresh-${tokens}`,
        });
      }
      throw new Error(`unexpected request ${url}`);
    }) as unknown as typeof fetch;
    return calls;
  }

  function vercelCredential(clientId?: string): {
    credential: WorkloadIdentity;
    fetched: () => number;
  } {
    let count = 0;
    const credential = new WorkloadIdentity(
      () => {
        count += 1;
        return `vercel-oidc-${count}`;
      },
      clientId !== undefined ? { clientId } : undefined,
    );
    return { credential, fetched: () => count };
  }

  function tokenRequests(
    calls: Array<{ url: string; init?: RequestInit }>,
  ): Array<{ headers: Record<string, string>; form: URLSearchParams }> {
    return calls
      .filter((call) => call.url === `${ZONE}/token`)
      .map((call) => ({
        headers: (call.init?.headers ?? {}) as Record<string, string>,
        form: new URLSearchParams(String(call.init?.body)),
      }));
  }

  it("row 48: registers nothing, and redeems and refreshes with the credential's assertion and client_id", async () => {
    const calls = zone();
    const { credential } = vercelCredential(CREDENTIAL_ID);
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: ZONE,
      clientId: CREDENTIAL_ID,
      applicationCredential: credential,
      tokens,
    });

    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: ATTEMPT,
    });
    const authorize = new URL(started.challenge.url);
    expect(authorize.searchParams.get("client_id")).toBe(CREDENTIAL_ID);
    expect(authorize.searchParams.get("redirect_uri")).toBe(ROUTE);
    expect(authorize.searchParams.get("state")).toBe(started.resume.state);
    expect(started.resume.clientId).toBe(CREDENTIAL_ID);
    expect(started.resume.callbackUrl).toBe(ROUTE);

    const state = new URL(started.challenge.url).searchParams.get("state")!;
    await auth.completeAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: ATTEMPT,
      resume: started.resume,
      callback: callback({ code: "auth-code", state }),
    });
    const result = await auth.getToken({ principal: userPrincipal(), connection });
    expect(result.token).toBe("zone-token-2");

    expect(calls.some((call) => call.url.endsWith("/register"))).toBe(false);
    const [redeem, refresh] = tokenRequests(calls);
    expect(redeem!.form.get("grant_type")).toBe("authorization_code");
    expect(redeem!.form.get("code")).toBe("auth-code");
    expect(redeem!.form.get("redirect_uri")).toBe(ROUTE);
    expect(redeem!.form.get("client_id")).toBe(CREDENTIAL_ID);
    expect(redeem!.form.get("client_assertion")).toBe("vercel-oidc-1");
    expect(redeem!.form.get("client_assertion_type")).toBe(
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    expect(redeem!.form.has("client_secret")).toBe(false);
    expect(redeem!.headers["Authorization"]).toBeUndefined();

    expect(refresh!.form.get("grant_type")).toBe("refresh_token");
    expect(refresh!.form.get("refresh_token")).toBe("refresh-1");
    expect(refresh!.form.get("client_id")).toBe(CREDENTIAL_ID);
    // A fresh assertion for every request.
    expect(refresh!.form.get("client_assertion")).toBe("vercel-oidc-2");
    expect(refresh!.form.get("client_assertion_type")).toBe(
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    expect(refresh!.form.has("client_secret")).toBe(false);
    expect(refresh!.headers["Authorization"]).toBeUndefined();

    const [grant] = await tokens.list(PRINCIPAL_KEY);
    expect(grant?.clientId).toBe(CREDENTIAL_ID);
    expect(grant?.refreshToken).toBe("refresh-2");
  });

  it("row 51: a credential that cannot authenticate the client is a configuration error at definition time", () => {
    const calls = zone();
    const unnamed = vercelCredential();
    expect(() =>
      interactive({
        resource: CALENDAR,
        zoneUrl: ZONE,
        clientId: CREDENTIAL_ID,
        applicationCredential: unnamed.credential,
      }),
    ).toThrow(AuthProviderConfigurationError);
    resetInteractiveDefinitions();
    expect(() =>
      interactive({
        resource: CALENDAR,
        zoneUrl: ZONE,
        clientId: CREDENTIAL_ID,
        applicationCredential: unnamed.credential,
      }),
    ).toThrow(/clientId is required for interactive grants/);
    resetInteractiveDefinitions();
    const noClientAuthentication = {
      getAuth: () => null,
      prepareTokenExchangeRequest: async () => {
        throw new Error("unused");
      },
    } as unknown as ApplicationCredential;
    expect(() =>
      interactive({
        resource: CALENDAR,
        zoneUrl: ZONE,
        clientId: CREDENTIAL_ID,
        applicationCredential: noClientAuthentication,
      }),
    ).toThrow(/must provide clientAuthentication/);
    expect(unnamed.fetched()).toBe(0);
    expect(calls).toEqual([]);
  });

  it("row 52: nothing credential-shaped is journaled or stored, and a second definition refreshes with its own credential", async () => {
    const calls = zone();
    const first = vercelCredential(CREDENTIAL_ID);
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: ZONE,
      clientId: CREDENTIAL_ID,
      applicationCredential: first.credential,
      connectionName: "Docs",
      tokens,
    });
    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: ATTEMPT,
    });
    await auth.completeAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: ATTEMPT,
      resume: started.resume,
      callback: callback({ code: "auth-code", state: started.resume.state }),
    });

    const journaled = JSON.stringify(started.resume);
    const stored = JSON.stringify(await tokens.list(PRINCIPAL_KEY));
    for (const text of [journaled, stored]) {
      expect(text).not.toContain("vercel-oidc");
      expect(text).not.toContain("assertion");
      expect(text).not.toContain("credential\"");
    }

    // A fresh process: another definition over the same store and client.
    const second = vercelCredential(CREDENTIAL_ID);
    const later = interactive({
      resource: CALENDAR,
      zoneUrl: ZONE,
      clientId: CREDENTIAL_ID,
      applicationCredential: second.credential,
      connectionName: "Docs, later",
      tokens,
    });
    const result = await later.getToken({ principal: userPrincipal(), connection });
    expect(result.token).toBe("zone-token-2");
    expect(first.fetched()).toBe(1);
    expect(second.fetched()).toBe(1);
    const refresh = tokenRequests(calls)[1]!;
    expect(refresh.form.get("grant_type")).toBe("refresh_token");
    expect(refresh.form.get("client_id")).toBe(CREDENTIAL_ID);
    expect(refresh.form.get("client_assertion")).toBe("vercel-oidc-1");
  });

  it("row 62: derives clientId from a WorkloadIdentity credential when omitted, with no registration, and redeems and refreshes with its assertion and client_id", async () => {
    const calls = zone();
    const { credential } = vercelCredential(CREDENTIAL_ID);
    const tokens = memoryAuthorizedTokenStore();
    const auth = interactive({
      resource: CALENDAR,
      zoneUrl: ZONE,
      applicationCredential: credential,
      tokens,
    });

    const started = await auth.startAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: ATTEMPT,
    });
    const authorize = new URL(started.challenge.url);
    expect(authorize.searchParams.get("client_id")).toBe(CREDENTIAL_ID);
    expect(authorize.searchParams.get("redirect_uri")).toBe(ROUTE);
    expect(authorize.searchParams.get("state")).toBe(started.resume.state);
    expect(started.resume.clientId).toBe(CREDENTIAL_ID);
    expect(started.resume.callbackUrl).toBe(ROUTE);

    const state = new URL(started.challenge.url).searchParams.get("state")!;
    await auth.completeAuthorization({
      principal: userPrincipal(),
      connection,
      callbackUrl: ATTEMPT,
      resume: started.resume,
      callback: callback({ code: "auth-code", state }),
    });
    const result = await auth.getToken({ principal: userPrincipal(), connection });
    expect(result.token).toBe("zone-token-2");

    expect(calls.some((call) => call.url.endsWith("/register"))).toBe(false);
    const [redeem, refresh] = tokenRequests(calls);
    expect(redeem!.form.get("grant_type")).toBe("authorization_code");
    expect(redeem!.form.get("code")).toBe("auth-code");
    expect(redeem!.form.get("redirect_uri")).toBe(ROUTE);
    expect(redeem!.form.get("client_id")).toBe(CREDENTIAL_ID);
    expect(redeem!.form.get("client_assertion")).toBe("vercel-oidc-1");
    expect(redeem!.form.get("client_assertion_type")).toBe(
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    expect(redeem!.form.has("client_secret")).toBe(false);
    expect(redeem!.headers["Authorization"]).toBeUndefined();

    expect(refresh!.form.get("grant_type")).toBe("refresh_token");
    expect(refresh!.form.get("refresh_token")).toBe("refresh-1");
    expect(refresh!.form.get("client_id")).toBe(CREDENTIAL_ID);
    expect(refresh!.form.get("client_assertion")).toBe("vercel-oidc-2");
    expect(refresh!.form.get("client_assertion_type")).toBe(
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    expect(refresh!.form.has("client_secret")).toBe(false);
    expect(refresh!.headers["Authorization"]).toBeUndefined();

    const [grant] = await tokens.list(PRINCIPAL_KEY);
    expect(grant?.clientId).toBe(CREDENTIAL_ID);
    expect(grant?.refreshToken).toBe("refresh-2");
  });

  it("row 63: an explicit clientId different from the WorkloadIdentity credential's client_id is a configuration error at definition time", () => {
    const calls = zone();
    const { credential, fetched } = vercelCredential(CREDENTIAL_ID);
    expect(() =>
      interactive({
        resource: CALENDAR,
        zoneUrl: ZONE,
        clientId: "other-credential-id",
        applicationCredential: credential,
      }),
    ).toThrow(AuthProviderConfigurationError);
    expect(fetched()).toBe(0);
    expect(calls).toEqual([]);
  });

  it("row 64: a WorkloadIdentity without client_id and no explicit clientId is a configuration error at definition time", () => {
    const calls = zone();
    const unnamed = vercelCredential();
    expect(() =>
      interactive({
        resource: CALENDAR,
        zoneUrl: ZONE,
        applicationCredential: unnamed.credential,
      }),
    ).toThrow(AuthProviderConfigurationError);
    expect(unnamed.fetched()).toBe(0);
    expect(calls).toEqual([]);
  });
});
