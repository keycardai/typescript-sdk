import { existsSync, readFileSync } from "node:fs";
import { afterEach, expect, it, jest } from "@jest/globals";
import express from "express";
import request from "supertest";
import { ConfigurationError } from "@keycardai/oauth/errors";
import { requireBearerAuth } from "./bearerAuth.js";
import { bearerJwt } from "../../../../test/authHeaders.js";

const path = new URL("../../../../../oauth/src/jwt/ml-dsa.test-vectors.json", import.meta.url);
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

it("reports unsupported configured ML-DSA once before inspecting credentials", async () => {
  const importKey = jest.spyOn(crypto.subtle, "importKey").mockRejectedValue(
    new DOMException("unsupported algorithm", "NotSupportedError"),
  );
  const report = jest.spyOn(console, "error").mockImplementation(() => {});
  const algorithms = ["RS256", "ML-DSA-65"];
  const app = express();
  app.use(requireBearerAuth({
    issuers: "https://issuer.example", resourceIdentifier: "https://resource.example", algorithms,
  }));
  const responses = await Promise.all([
    request(app).get("/"),
    request(app).get("/").set("Authorization", bearerJwt({ alg: "ML-DSA-65" })),
  ]);
  for (const response of responses) {
    expect(response.status).toBe(503);
    expect(response.headers["www-authenticate"]).toBeUndefined();
  }
  expect(importKey).toHaveBeenCalledTimes(1);
  expect(report).toHaveBeenCalledTimes(1);
  expect(report.mock.calls[0][0]).toBeInstanceOf(ConfigurationError);
});

vectorIt.each(native ? [true, false] : [false])("row 26: verifies ML-DSA only with opt-in (%s)", async (optIn) => {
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

it.each(["shared", "perZone"])("uses the configured allowlist for %s verification", async (mode) => {
  const issuers = "https://example.com";
  const issuer = "https://alpha.example.com";
  const audience = "https://api.example.com/mcp";
  const signingAlgorithm = { name: "ECDSA", namedCurve: "P-256" };
  const { privateKey, publicKey } = await crypto.subtle.generateKey(signingAlgorithm, true, ["sign", "verify"]);
  const kid = "p256";
  const jwk = { ...await crypto.subtle.exportKey("jwk", publicKey), kid, alg: "ES256" };
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const header = encode({ alg: "ES256", kid });
  const iat = Math.floor(Date.now() / 1000);
  const payload = encode({ iss: issuer, sub: "user", aud: audience, client_id: "mcp-client", iat, exp: iat + 60 });
  const input = `${header}.${payload}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, Buffer.from(input));

  jest.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
    if (String(url) === `${issuer}/jwks`) return Response.json({ keys: [jwk] });
    expect(String(url)).toBe(`${issuer}/.well-known/oauth-authorization-server`);
    return Response.json({ issuer, jwks_uri: `${issuer}/jwks` });
  });
  const binding = mode === "shared"
    ? { multiResource: true, audiences: [audience] }
    : { zoneResolver: () => "alpha" };
  for (const algorithms of [undefined, ["ES256"]]) {
    const app = express();
    app.use(requireBearerAuth({ issuers, resourceIdentifiersByZone: { alpha: audience }, ...binding, algorithms }));
    app.get("/", (_req, res) => { res.send("protected"); });
    const response = await request(app).get("/").set(
      "Authorization", `Bearer ${input}.${Buffer.from(signature).toString("base64url")}`,
    );
    expect(response.status).toBe(algorithms ? 200 : 401);
    if (!algorithms) expect(response.headers["www-authenticate"]).toContain('error="invalid_token"');
  }
});
