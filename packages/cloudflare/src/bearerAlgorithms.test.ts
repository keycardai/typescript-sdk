import { existsSync, readFileSync } from "node:fs";
import { afterEach, expect, it, jest } from "@jest/globals";
import { ConfigurationError } from "@keycardai/oauth/errors";
import { verifyBearerToken } from "./auth.js";
import { createKeycardWorker } from "./worker.js";
import type { KeycardEnv } from "./types.js";

const path = new URL("../../oauth/src/jwt/ml-dsa.test-vectors.json", import.meta.url);
const vectors = existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined;
const key = vectors?.["ML-DSA-65"];
const native = key && await crypto.subtle.importKey(
  "raw-public" as "raw", Uint8Array.from(Buffer.from(key.jwk.pub, "base64url")), key.jwk.alg, false, ["verify"],
).then(() => true, (error: unknown) => {
  if (error && typeof error === "object" && "name" in error &&
    (error.name === "TypeError" || error.name === "NotSupportedError")) return false;
  throw error;
});
const vectorIt = key ? it : it.skip;

afterEach(() => jest.restoreAllMocks());

it("rejects an unsupported algorithm at setup", () => {
  expect(() => createKeycardWorker({
    resourceIdentifier: "https://resource.example",
    algorithms: ["HS256"],
    fetch: async () => new Response("protected"),
  })).toThrow(ConfigurationError);
});

vectorIt.each(native ? [true, false] : [false])("rows 6 and shared 26: verifies ML-DSA only with opt-in (%s)", async (optIn) => {
  const payload = Buffer.from(JSON.stringify(vectors.claims)).toString("base64url");
  const token = `${key.header}.${payload}.${key.signature}`;
  const options = optIn ? { algorithms: ["ML-DSA-65"] } : {};
  const jwks = `${vectors.trusted_issuer}/jwks`;
  jest.spyOn(Date, "now").mockReturnValue(vectors.clock * 1000);
  jest.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
    if (String(url) === jwks) return Response.json({ keys: [key.jwk] });
    expect(String(url)).toBe(`${vectors.trusted_issuer}/.well-known/oauth-authorization-server`);
    return Response.json({ issuer: vectors.trusted_issuer, jwks_uri: jwks });
  });
  const binding = { resourceIdentifier: vectors.audience, ...options };
  const request = new Request(vectors.audience, { headers: { Authorization: `Bearer ${token}` } });
  const standalone = await verifyBearerToken(request, { issuers: vectors.trusted_issuer, ...binding });
  const worker = createKeycardWorker({ ...binding, fetch: async () => new Response("protected") });
  const env = { KEYCARD_ISSUER: vectors.trusted_issuer } as KeycardEnv;
  const response = await worker.fetch!(request, env, {} as ExecutionContext);
  expect(response.status).toBe(optIn ? 200 : 401);
  if (optIn) {
    expect(standalone).toMatchObject({ clientId: vectors.claims.client_id });
    expect(await response.text()).toBe("protected");
  } else {
    expect((standalone as Response).status).toBe(401);
    expect(response.headers.get("WWW-Authenticate")).toContain('error="invalid_token"');
  }
});
