import { existsSync, readFileSync } from "node:fs";
import { afterEach, expect, it, jest } from "@jest/globals";
import express from "express";
import request from "supertest";
import { ConfigurationError } from "@keycardai/oauth/errors";
import { requireBearerAuth } from "./server/auth/middleware/bearerAuth.js";

const path = new URL("../../oauth/src/jwt/ml-dsa.test-vectors.json", import.meta.url);
const vectors = existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined;
const key = vectors?.["ML-DSA-65"];
const native = key && await crypto.subtle.importKey(
  "raw-public" as "raw", Uint8Array.from(Buffer.from(key.jwk.pub, "base64url")), key.jwk.alg, false, ["verify"],
).then(() => true, () => false);
const vectorIt = native ? it : it.skip;

afterEach(() => jest.restoreAllMocks());

vectorIt.each([true, false])("row 26: verifies ML-DSA only with opt-in (%s)", async (optIn) => {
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
  const app = express();
  app.use(requireBearerAuth({ issuers: vectors.trusted_issuer, resourceIdentifier: vectors.audience, ...options }));
  app.get("/", (_req, res) => { res.send("protected"); });
  const response = await request(app).get("/").set("Authorization", `Bearer ${token}`);
  expect(response.status).toBe(optIn ? 200 : 401);
  if (optIn) expect(response.text).toBe("protected");
  else expect(response.headers["www-authenticate"]).toContain('error="invalid_token"');
});

it("row 27: rejects a supplied verifier with an allowlist at construction", () => {
  const verifier = { verifyAccessToken: async () => { throw new Error("unexpected verification"); } };
  expect(() => requireBearerAuth({ verifier, algorithms: [] })).toThrow(ConfigurationError);
});
