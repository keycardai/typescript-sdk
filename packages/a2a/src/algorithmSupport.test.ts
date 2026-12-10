import { afterEach, expect, it, jest } from "@jest/globals";
import express, { type Request } from "express";
import request from "supertest";
import { jsonRpcHandler, restHandler } from "@a2a-js/sdk/server/express";
import { ConfigurationError } from "@keycardai/oauth/errors";
import { keycardUserBuilder } from "./auth.js";
import { buildAgentCard, createKeycardRequestHandler } from "./server.js";
import { basicAuth } from "../test/authHeaders.js";

// The probe result is cached per process, so this suite runs in its own file.
afterEach(() => jest.restoreAllMocks());

it("answers every request with one 503 when the runtime lacks a configured ML-DSA algorithm", async () => {
  const importKey = jest.spyOn(crypto.subtle, "importKey").mockRejectedValue(
    new DOMException("unsupported algorithm", "NotSupportedError"),
  );
  const report = jest.spyOn(console, "error").mockImplementation(() => {});
  const fetch = jest.spyOn(globalThis, "fetch");
  let executed = false;
  const requestHandler = createKeycardRequestHandler({
    async execute(_context, eventBus) { executed = true; eventBus.finished(); },
    async cancelTask() {},
  }, buildAgentCard({
    serviceName: "Test Agent",
    clientId: "client-id",
    clientSecret: "secret",
    identityUrl: "https://agent.example.com",
    zoneId: "zone-abc",
  }));
  const userBuilder = keycardUserBuilder({
    issuer: "https://issuer.example",
    audience: "https://resource.example",
    algorithms: ["RS256", "ML-DSA-65"],
  });
  const app = express();
  app.use("/a2a/jsonrpc", jsonRpcHandler({ requestHandler, userBuilder }));
  app.use("/a2a/rest", restHandler({ requestHandler, userBuilder }));
  const claims = Buffer.from(JSON.stringify({
    iss: "https://issuer.example", aud: "https://resource.example", sub: "u", exp: 4102444800,
  })).toString("base64url");
  const bearer = (alg: string) =>
    `Bearer ${Buffer.from(JSON.stringify({ alg, kid: "k" })).toString("base64url")}.${claims}.AA`;
  const message = {
    jsonrpc: "2.0", id: "req-1", method: "SendMessage",
    params: { message: { messageId: "msg-1", role: "ROLE_USER", parts: [{ text: "hi" }] } },
  };
  const send = (path: string, authorization?: string) => {
    const pending = path === "jsonrpc"
      ? request(app).post("/a2a/jsonrpc").set("Content-Type", "application/json").set("A2A-Version", "1.0").send(message)
      : request(app).get("/a2a/rest/tasks/t1").set("A2A-Version", "1.0");
    return authorization ? pending.set("Authorization", authorization) : pending;
  };
  const responses = await Promise.all(["jsonrpc", "rest"].flatMap((path) =>
    [undefined, basicAuth("user", "pass"), bearer("RS256"), bearer("ML-DSA-65")].map((authorization) => send(path, authorization))));
  for (const response of responses) {
    expect(response.status).toBe(503);
    expect(response.body).toEqual({ error: "temporarily_unavailable" });
    expect(response.headers["www-authenticate"]).toBeUndefined();
  }
  await expect(userBuilder({ headers: { authorization: bearer("ML-DSA-65") } } as Request))
    .rejects.toBeInstanceOf(ConfigurationError);
  expect(executed).toBe(false);
  expect(fetch).not.toHaveBeenCalled();
  expect(importKey).toHaveBeenCalledTimes(1);
  const probeReports = report.mock.calls.filter(([error]) =>
    error instanceof ConfigurationError && /WebCrypto ML-DSA support is required/.test(error.message) && /ML-DSA-65/.test(error.message));
  expect(probeReports).toHaveLength(1);
});
