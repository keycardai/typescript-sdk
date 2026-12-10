import { afterEach, expect, it, jest } from "@jest/globals";
import express from "express";
import request from "supertest";
import { ConfigurationError } from "@keycardai/oauth/errors";
import { requireBearerAuth } from "./bearerAuth.js";
import { createKeycardMiddleware } from "./middleware.js";
import { basicAuth } from "../test/basicAuth.js";

// The probe result is cached per process, so this suite runs in its own file.
afterEach(() => jest.restoreAllMocks());

it("answers every request with one 503 when the runtime lacks a configured ML-DSA algorithm", async () => {
  const importKey = jest.spyOn(crypto.subtle, "importKey").mockRejectedValue(
    new DOMException("unsupported algorithm", "NotSupportedError"),
  );
  const report = jest.spyOn(console, "error").mockImplementation(() => {});
  const fetch = jest.spyOn(globalThis, "fetch");
  const options = {
    zoneUrl: "https://issuer.example",
    resourceIdentifier: "https://resource.example",
    algorithms: ["RS256", "ML-DSA-44"],
  };
  const appErrors: unknown[] = [];
  for (const middleware of [requireBearerAuth(options), createKeycardMiddleware(options).requireBearerAuth()]) {
    const app = express();
    app.use(middleware);
    app.get("/", (_req, res) => { res.send("protected"); });
    app.use((error: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
      appErrors.push(error);
      res.status(500).end();
    });
    const responses = await Promise.all([
      request(app).get("/"),
      request(app).get("/").set("Authorization", basicAuth("user", "pass")),
      request(app).get("/").set("Authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.e30.AA"),
      request(app).get("/").set("Authorization", "Bearer eyJhbGciOiJNTC1EU0EtNDQifQ.e30.AA"),
    ]);
    for (const response of responses) {
      expect(response.status).toBe(503);
      expect(response.body).toEqual({ error: "temporarily_unavailable" });
      expect(response.headers["www-authenticate"]).toBeUndefined();
    }
  }
  expect(appErrors).toEqual([]);
  expect(fetch).not.toHaveBeenCalled();
  expect(importKey).toHaveBeenCalledTimes(1);
  expect(report).toHaveBeenCalledTimes(1);
  expect(report.mock.calls[0][0]).toBeInstanceOf(ConfigurationError);
});
