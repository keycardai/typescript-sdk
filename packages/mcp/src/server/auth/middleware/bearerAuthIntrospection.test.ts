import { jest } from "@jest/globals";
import express from "express";
import supertest from "supertest";
import { JWKSOAuthKeyring, JWTSigner, type PrivateKeyring } from "@keycardai/oauth";
import { ConfigurationError } from "@keycardai/oauth/errors";
import { ClientSecret } from "@keycardai/oauth/server";
import { JWTOAuthTokenVerifier } from "../verifiers/jwt.js";
import { requireBearerAuth, type AuthenticatedRequest, type BearerAuthMiddlewareOptions } from "./bearerAuth.js";

describe("requireBearerAuth introspection", () => {
  const issuer = "https://a.keycard.cloud";
  const otherIssuer = "https://b.keycard.cloud";
  const resourceIdentifier = "https://api.example.com/mcp";
  const metadataUrl = "https://api.example.com/.well-known/oauth-protected-resource/mcp";
  const introspectionPath = "/oauth/introspect";
  const kid = "test-key-1";
  const credential = new ClientSecret("resource-owner", "resource-secret");
  const options = { issuers: issuer, resourceIdentifier, introspect: true, credential };
  const authorization = `Basic ${btoa("resource-owner:resource-secret")}`;

  let privateKey: CryptoKey;
  let publicJwk: JsonWebKey;

  beforeAll(async () => {
    const pair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    );
    privateKey = pair.privateKey;
    publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  });

  beforeEach(() => {
    jest.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => jest.restoreAllMocks());

  function stubZone(replies: Array<() => Response> = [], hasEndpoint = true) {
    const calls: Array<{ issuer: string; token: string | null; authorization: string | null }> = [];
    const transport = jest.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = new URL(String(input instanceof Request ? input.url : input));
      switch (url.pathname) {
        case "/.well-known/oauth-authorization-server":
          return Response.json({
            issuer: url.origin,
            jwks_uri: url.origin + "/jwks",
            token_endpoint: url.origin + "/oauth/token",
            ...(hasEndpoint ? { introspection_endpoint: url.origin + introspectionPath } : {}),
          });
        case "/jwks":
          return Response.json({ keys: [{ ...publicJwk, kid, alg: "RS256", use: "sig" }] });
        case introspectionPath:
          calls.push({
            issuer: url.origin,
            token: new URLSearchParams(String(init?.body)).get("token"),
            authorization: new Headers(init?.headers).get("authorization"),
          });
          expect(init?.method).toBe("POST");
          expect(init?.signal).toBeInstanceOf(AbortSignal);
          return replies.shift()?.() ?? Response.json({ active: true });
        default:
          throw new Error("Unexpected outbound request");
      }
    });
    const fetchSpy = jest.spyOn(globalThis, "fetch").mockImplementation(transport);
    return { calls, transport, fetchSpy };
  }

  async function signToken(aud: string | string[] = resourceIdentifier, iss = issuer): Promise<string> {
    const keyring: PrivateKeyring = { key: async () => ({ key: privateKey, kid, issuer: iss }) };
    const now = Math.floor(Date.now() / 1000);
    return new JWTSigner(keyring).sign({
      iss, sub: "user-1", aud, client_id: "mcp-client", iat: now, exp: now + 3600,
    });
  }

  function protectedRoute(authOptions: BearerAuthMiddlewareOptions) {
    const app = express();
    const handler = jest.fn((req: express.Request, res: express.Response) => {
      res.json({ clientId: (req as AuthenticatedRequest).auth.clientId });
    });
    app.use(requireBearerAuth(authOptions), handler);
    return { handler, send: (token: string) => supertest(app).get("/mcp").set("Authorization", `Bearer ${token}`) };
  }

  it("row 18, live row 3 analogue: introspects the presented token with the resource owner credential", async () => {
    const { calls } = stubZone();
    const route = protectedRoute(options);
    const token = await signToken();
    await route.send(token).expect(200, { clientId: "mcp-client" });
    expect(calls).toEqual([{ issuer, token, authorization }]);
    expect(route.handler).toHaveBeenCalledTimes(1);
  });

  it("row 18: uses the verified issuer from a prebuilt verifier", async () => {
    const { calls, transport, fetchSpy } = stubZone();
    const introspectionFetch = jest.fn(transport);
    const verifier = new JWTOAuthTokenVerifier(new JWKSOAuthKeyring(), { issuers: issuer, resourceIdentifier });
    const route = protectedRoute({
      verifier, resourceIdentifier, introspect: true, credential, introspectionFetch, introspectionTimeoutMs: 500,
    });
    const token = await signToken();
    await route.send(token).expect(200, { clientId: "mcp-client" });
    expect(fetchSpy.mock.calls.every(([, init]) => init?.method !== "POST")).toBe(true);
    expect(introspectionFetch.mock.calls.map(([input]) => String(input))).toEqual([
      issuer + "/.well-known/oauth-authorization-server", issuer + introspectionPath,
    ]);
    expect(calls).toEqual([{ issuer, token, authorization }]);
    expect(route.handler).toHaveBeenCalledTimes(1);
  });

  it("row 19, live row 5 analogue: rejects an inactive token whose matching audience is later", async () => {
    const { calls } = stubZone([() => Response.json({ active: false })]);
    const route = protectedRoute(options);
    const token = await signToken(["https://other-app.example.com", resourceIdentifier]);
    await route.send(token).expect(401).expect("WWW-Authenticate",
      `Bearer error="invalid_token", error_description="Token is inactive", resource_metadata="${metadataUrl}"`);
    expect(calls).toEqual([{ issuer, token, authorization }]);
    expect(route.handler).not.toHaveBeenCalled();
  });

  it.each([
    ["transport", () => { throw new Error("zone unavailable"); }],
    ["HTTP", () => new Response(null, { status: 502 })],
    ["invalid_client", () => Response.json({ error: "invalid_client" }, { status: 401 })],
    ["server_error", () => Response.json({ error: "server_error" }, { status: 500 })],
    ["malformed response", () => Response.json({ active: "yes" })],
  ] as const)("row 20: maps %s failure to 503 without a challenge", async (_name, fail) => {
    const { calls } = stubZone([fail]);
    const route = protectedRoute(options);
    const token = await signToken();
    const response = await route.send(token).expect(503, { error: "temporarily_unavailable" });
    expect(response.headers["www-authenticate"]).toBeUndefined();
    expect(calls).toEqual([{ issuer, token, authorization }]);
    expect(route.handler).not.toHaveBeenCalled();
  });

  it("row 20: maps discovery without an introspection endpoint to 503", async () => {
    const { fetchSpy } = stubZone([], false);
    const route = protectedRoute(options);
    const response = await route.send(await signToken()).expect(503, { error: "temporarily_unavailable" });
    expect(response.headers["www-authenticate"]).toBeUndefined();
    expect(fetchSpy.mock.calls.every(([, init]) => init?.method !== "POST")).toBe(true);
    expect(route.handler).not.toHaveBeenCalled();
  });

  it("row 21: skips introspection for an invalid token or when disabled", async () => {
    const { calls } = stubZone();
    const invalid = protectedRoute(options);
    await invalid.send(await signToken("urn:other")).expect(401).expect("WWW-Authenticate", /invalid_token/);
    expect(invalid.handler).not.toHaveBeenCalled();
    const token = await signToken();
    for (const introspect of [undefined, false]) {
      const route = protectedRoute({ ...options, introspect });
      await route.send(token).expect(200);
      expect(route.handler).toHaveBeenCalledTimes(1);
    }
    expect(calls).toHaveLength(0);
  });

  it("row 22, live row 4 analogue: checks the same token again after session revocation", async () => {
    const { calls } = stubZone([() => Response.json({ active: true }), () => Response.json({ active: false })]);
    const route = protectedRoute(options);
    const token = await signToken();
    await route.send(token).expect(200);
    await route.send(token).expect(401).expect("WWW-Authenticate", /invalid_token/);
    expect(calls.map(call => call.token)).toEqual([token, token]);
    expect(route.handler).toHaveBeenCalledTimes(1);
  });

  it("row 23: rejects missing, unauthenticating and unkeyed multi-zone credentials at construction", () => {
    const withoutAuthentication = {
      getAuth: () => null,
      prepareTokenExchangeRequest: credential.prepareTokenExchangeRequest,
    };
    expect(() => requireBearerAuth({ ...options, credential: undefined })).toThrow(ConfigurationError);
    expect(() => requireBearerAuth({ ...options, credential: withoutAuthentication })).toThrow(ConfigurationError);
    const issuers = [issuer, otherIssuer];
    expect(() => requireBearerAuth({ ...options, issuers })).toThrow(ConfigurationError);
    const verifier = new JWTOAuthTokenVerifier(new JWKSOAuthKeyring(), { issuers, resourceIdentifier });
    expect(() => requireBearerAuth({ verifier, resourceIdentifier, introspect: true, credential }))
      .toThrow(ConfigurationError);
    expect(() => requireBearerAuth({
      issuers: "https://keycard.cloud", resourceIdentifiersByZone: { a: resourceIdentifier, b: resourceIdentifier },
      multiResource: true, audiences: [resourceIdentifier], introspect: true, credential,
    })).toThrow(ConfigurationError);
  });

  it("rejects a nonpositive introspection timeout at construction", () => {
    expect(() => requireBearerAuth({ ...options, introspectionTimeoutMs: 0 }))
      .toThrow("introspectionTimeoutMs must be a positive integer");
  });

  it("row 24: selects issuer-keyed credentials and fails closed for an unconfigured zone", async () => {
    const { calls } = stubZone();
    const route = protectedRoute({
      issuers: "https://keycard.cloud", resourceIdentifiersByZone: { a: resourceIdentifier, b: resourceIdentifier },
      multiResource: true, audiences: [resourceIdentifier], introspect: true,
      credential: new ClientSecret({ [issuer]: ["zone-a", "secret-a"] }),
    });
    const token = await signToken();
    await route.send(token).expect(200);
    const response = await route.send(await signToken(resourceIdentifier, otherIssuer))
      .expect(503, { error: "temporarily_unavailable" });
    expect(response.headers["www-authenticate"]).toBeUndefined();
    expect(calls).toEqual([{ issuer, token, authorization: `Basic ${btoa("zone-a:secret-a")}` }]);
    expect(route.handler).toHaveBeenCalledTimes(1);
  });

  it.each([
    { row: "25", outcome: () => Response.json({ active: true }), status: 403, error: "insufficient_scope" },
    { row: "25a", outcome: () => Response.json({ active: false }), status: 401, error: "invalid_token" },
    { row: "25b", outcome: () => Response.json({}, { status: 500 }), status: 503, error: undefined },
  ])("row $row: resolves token activity before checking scopes", async ({ outcome, status, error }) => {
    const { calls } = stubZone([outcome]);
    const route = protectedRoute({ ...options, requiredScopes: ["read"] });
    const response = await route.send(await signToken()).expect(status);
    if (error) {
      expect(response.headers["www-authenticate"]).toContain(`error="${error}"`);
    } else {
      expect(response.headers["www-authenticate"]).toBeUndefined();
      expect(response.body).toEqual({ error: "temporarily_unavailable" });
    }
    expect(calls).toHaveLength(1);
    expect(route.handler).not.toHaveBeenCalled();
  });
});
