import { existsSync, readFileSync } from "node:fs";
import { afterEach, expect, it, jest } from "@jest/globals";
import express from "express";
import request from "supertest";
import { ConfigurationError } from "@keycardai/oauth/errors";
import { TokenVerifier } from "@keycardai/oauth/server";
import { requireBearerAuth, type BearerAuthOptions } from "./bearerAuth.js";
import { createKeycardMiddleware } from "./middleware.js";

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
  const options = {
    zoneUrl: "https://issuer.example",
    resourceIdentifier: "https://resource.example",
    algorithms: ["HS256"],
  };
  expect(() => requireBearerAuth(options)).toThrow(ConfigurationError);
  expect(() => createKeycardMiddleware(options).requireBearerAuth()).toThrow(ConfigurationError);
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
  const binding = { zoneUrl: vectors.trusted_issuer, resourceIdentifier: vectors.audience, ...options };
  for (const middleware of [requireBearerAuth(binding), createKeycardMiddleware(binding).requireBearerAuth()]) {
    const app = express();
    app.use(middleware);
    app.get("/", (_req, res) => { res.send("protected"); });
    const response = await request(app).get("/").set("Authorization", `Bearer ${token}`);
    expect(response.status).toBe(optIn ? 200 : 401);
    if (optIn) expect(response.text).toBe("protected");
    else expect(response.headers["www-authenticate"]).toContain('error="invalid_token"');
  }
});

it("rows 7 and shared 27: rejects a supplied verifier with an allowlist at construction", () => {
  const verifier = new TokenVerifier({ issuer: "https://issuer.example", audience: "https://resource.example" });
  const options = { verifier, algorithms: [] } as unknown as BearerAuthOptions;
  expect(() => requireBearerAuth(options)).toThrow(ConfigurationError);
});
