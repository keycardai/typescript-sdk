import { existsSync, readFileSync } from "node:fs";
import { afterEach, expect, it, jest } from "@jest/globals";
import type { Request } from "express";
import { ConfigurationError } from "@keycardai/oauth/errors";
import { KeycardUser, keycardUserBuilder, UNAUTHENTICATED_JSONRPC_CODE } from "./auth.js";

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
  expect(() => keycardUserBuilder({
    issuer: "https://issuer.example",
    audience: "https://resource.example",
    algorithms: ["HS256"],
  })).toThrow(ConfigurationError);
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
  const build = keycardUserBuilder({ issuer: vectors.trusted_issuer, audience: vectors.audience, ...options });
  const request = { headers: { authorization: `Bearer ${token}` } } as Request;
  if (optIn) await expect(build(request)).resolves.toBeInstanceOf(KeycardUser);
  else await expect(build(request)).rejects.toMatchObject({ envelopeCode: UNAUTHENTICATED_JSONRPC_CODE });
});
