import { existsSync, readFileSync } from "node:fs";
import { afterEach, expect, it, jest } from "@jest/globals";
import { ConfigurationError } from "@keycardai/oauth/errors";
import { zoneAuthenticator } from "./servedAuth.js";
import { bearerJwt } from "../test/authHeaders.js";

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

it("reports unsupported configured ML-DSA once before inspecting credentials", async () => {
  const importKey = jest.spyOn(crypto.subtle, "importKey").mockRejectedValue(
    new DOMException("unsupported algorithm", "NotSupportedError"),
  );
  const report = jest.spyOn(console, "error").mockImplementation(() => {});
  const algorithms = ["RS256", "ML-DSA-65"];
  const resource = "https://resource.example";
  const hook = zoneAuthenticator({ zoneUrl: "https://issuer.example", resource, algorithms });
  await Promise.all([
    expect(hook(new Request(resource))).rejects.toMatchObject({ status: 503 }),
    expect(hook(new Request(resource, {
      headers: { Authorization: bearerJwt({ alg: "ML-DSA-65" }) },
    }))).rejects.toMatchObject({ status: 503 }),
  ]);
  expect(importKey).toHaveBeenCalledTimes(1);
  expect(report).toHaveBeenCalledTimes(1);
  expect(report.mock.calls[0][0]).toBeInstanceOf(ConfigurationError);
});

it("rejects an unsupported algorithm at setup", () => {
  expect(() => zoneAuthenticator({
    zoneUrl: "https://issuer.example",
    resource: "https://resource.example",
    algorithms: ["HS256"],
  })).toThrow(ConfigurationError);
});

vectorIt.each(native ? [true, false] : [false])("row 73: verifies ML-DSA only with opt-in (%s)", async (optIn) => {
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
  const hook = zoneAuthenticator({ zoneUrl: vectors.trusted_issuer, resource: vectors.audience, ...options });
  const request = new Request(vectors.audience, { headers: { Authorization: `Bearer ${token}` } });
  if (optIn) await expect(hook(request)).resolves.toMatchObject({ identity: vectors.claims.sub });
  else await expect(hook(request)).rejects.toMatchObject({ status: 401 });
});

it("row 74: rejects a custom verify hook with an allowlist at construction", () => {
  expect(() => zoneAuthenticator({
    zoneUrl: "https://issuer.example",
    resource: "https://resource.example",
    verify: async () => ({ identity: "caller" }),
    algorithms: [],
  })).toThrow(ConfigurationError);
});
