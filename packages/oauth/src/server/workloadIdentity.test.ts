import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { jest } from "@jest/globals";
import {
  DEFAULT_FILE_TOKEN_ENV_VARS,
  FileTokenSource,
  FlyTokenSource,
  GCPMetadataTokenSource,
  WorkloadIdentity,
  WorkloadIdentityConfigurationError,
  WorkloadIdentityRuntimeError,
} from "./workloadIdentity.js";
import { EKSWorkloadIdentity } from "./eksWorkloadIdentity.js";
import { ConfigurationError } from "../errors.js";

function makeTokenFile(contents: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wif-"));
  const file = path.join(dir, "token");
  fs.writeFileSync(file, contents);
  return file;
}

const savedEnv: Record<string, string | undefined> = {};

beforeEach(() => {
  for (const name of DEFAULT_FILE_TOKEN_ENV_VARS) {
    savedEnv[name] = process.env[name];
    delete process.env[name];
  }
});

afterEach(() => {
  for (const name of DEFAULT_FILE_TOKEN_ENV_VARS) {
    if (savedEnv[name] === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = savedEnv[name];
    }
  }
  delete process.env.CUSTOM_TOKEN_FILE;
});

describe("WorkloadIdentity", () => {
  it("rejects a null source at construction", () => {
    expect(() => new WorkloadIdentity(null as never)).toThrow(
      WorkloadIdentityConfigurationError,
    );
  });

  it("rejects a non-callable source at construction", () => {
    expect(() => new WorkloadIdentity({} as never)).toThrow(
      WorkloadIdentityConfigurationError,
    );
  });

  it("uses assertion-based auth, not basic auth", () => {
    const credential = new WorkloadIdentity(async () => "platform-token");
    expect(credential.getAuth()).toBeNull();
  });

  it("prepares the exchange request from the source token", async () => {
    const credential = new WorkloadIdentity(async () => "platform-token");

    const request = await credential.prepareTokenExchangeRequest(
      "subject-token",
      "https://resource.example.com",
    );

    expect(request.clientAssertion).toBe("platform-token");
    expect(request.clientAssertionType).toBe(
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    expect(request.subjectToken).toBe("subject-token");
    expect(request.subjectTokenType).toBe("urn:ietf:params:oauth:token-type:access_token");
    expect(request.resource).toBe("https://resource.example.com");
    expect(request.clientId).toBeUndefined();
  });

  it("carries clientId when configured", async () => {
    const credential = new WorkloadIdentity(async () => "platform-token", {
      clientId: "acr_123",
    });

    const request = await credential.prepareTokenExchangeRequest(
      "subject-token",
      "https://resource.example.com",
    );

    expect(request.clientId).toBe("acr_123");
  });

  it("accepts a sync function source", async () => {
    const credential = new WorkloadIdentity(() => "sync-token");

    const request = await credential.prepareTokenExchangeRequest(
      "subject-token",
      "https://resource.example.com",
    );

    expect(request.clientAssertion).toBe("sync-token");
  });

  it("calls a bare token source with the credential as its receiver", async () => {
    const credential = new WorkloadIdentity(
      function (this: WorkloadIdentity) { return `token-for-${this.clientId}`; },
      { clientId: "acr_123" },
    );

    await expect(
      credential.prepareTokenExchangeRequest("subject-token", "https://resource.example.com"),
    ).resolves.toMatchObject({ clientAssertion: "token-for-acr_123" });
    await expect(
      credential.clientAuthentication("https://zone.example.com", "https://zone.example.com/token"),
    ).resolves.toMatchObject({ form: { client_assertion: "token-for-acr_123" } });
  });

  it("fetches a fresh token on every exchange", async () => {
    let calls = 0;
    const credential = new WorkloadIdentity(async () => `token-${++calls}`);

    for (const expected of [1, 2]) {
      const request = await credential.prepareTokenExchangeRequest(
        "subject-token",
        "https://resource.example.com",
      );
      expect(request.clientAssertion).toBe(`token-${expected}`);
    }
    expect(calls).toBe(2);
  });

  it.each([undefined, 429, 503])("row 23: wraps an unmarked custom source error with status %s", async (status) => {
    const cause = new Error("socket unavailable");
    if (status !== undefined) {
      Object.assign(cause, { cause: { status } });
    }
    const credential = new WorkloadIdentity(async () => {
      throw cause;
    });

    const attempt = credential.prepareTokenExchangeRequest(
      "subject-token",
      "https://resource.example.com",
    );

    await expect(attempt).rejects.toThrow(WorkloadIdentityRuntimeError);
    await attempt.catch((error: WorkloadIdentityRuntimeError) => {
      expect(error.source).toBe("custom");
      expect(error.cause).toBe(cause);
      expect(error.retryable).toBe(false);
    });
  });

  it("passes through a typed source error untouched", async () => {
    const typed = new WorkloadIdentityRuntimeError("token file is empty", {
      source: "file",
    });
    const credential = new WorkloadIdentity(async () => {
      throw typed;
    });

    await expect(
      credential.prepareTokenExchangeRequest("subject-token", "https://resource.example.com"),
    ).rejects.toBe(typed);
  });

  it("row 24: passes through an explicitly marked custom error", async () => {
    const cause = new Error("source unavailable");
    const typed = new WorkloadIdentityRuntimeError("transient", {
      source: "test-source",
      cause,
      retryable: true,
    });
    const credential = new WorkloadIdentity(() => { throw typed; });
    const attempt = credential.prepareTokenExchangeRequest("subject-token", "https://resource.example.com");
    await expect(attempt).rejects.toBe(typed);
    await expect(attempt).rejects.toMatchObject({ source: "test-source", cause, retryable: true });
  });

  it("rejects an empty token from the source", async () => {
    const credential = new WorkloadIdentity(async () => "   \n");

    await expect(
      credential.prepareTokenExchangeRequest("subject-token", "https://resource.example.com"),
    ).rejects.toThrow(WorkloadIdentityRuntimeError);
  });
});

describe("WorkloadIdentity clientAuthentication", () => {
  const ISSUER = "https://acme.keycard.cloud";
  const ENDPOINT = `${ISSUER}/oauth/2/device_authorization`;
  const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

  it.each([
    {
      name: "without clientId",
      options: undefined,
      form: { client_assertion: "platform-token", client_assertion_type: JWT_BEARER },
    },
    {
      name: "with clientId",
      options: { clientId: "acr_123" },
      form: { client_assertion: "platform-token", client_assertion_type: JWT_BEARER, client_id: "acr_123" },
    },
  ])("returns the source token as the assertion and no headers ($name)", async ({ options, form }) => {
    const credential = new WorkloadIdentity(async () => "platform-token", options);

    await expect(credential.clientAuthentication(ISSUER, ENDPOINT)).resolves.toStrictEqual({ headers: {}, form });
  });

  it("sends a token that is not a JWT unchanged", async () => {
    const credential = new WorkloadIdentity(() => "opaque value");

    const auth = await credential.clientAuthentication(ISSUER, ENDPOINT);

    expect(auth.form.client_assertion).toBe("opaque value");
  });

  it("fetches a fresh token on every call", async () => {
    let n = 0;
    const credential = new WorkloadIdentity(async () => `token-${++n}`);

    const first = await credential.clientAuthentication(ISSUER, ENDPOINT);
    const second = await credential.clientAuthentication(ISSUER, ENDPOINT);

    expect([first.form.client_assertion, second.form.client_assertion]).toEqual(["token-1", "token-2"]);
  });

  it("checkClientAuthentication requires clientId for the interactive grants", () => {
    expect(() => new WorkloadIdentity(async () => "platform-token").checkClientAuthentication()).toThrow(
      ConfigurationError,
    );
    expect(() =>
      new WorkloadIdentity(async () => "platform-token", { clientId: "acr_123" }).checkClientAuthentication(),
    ).not.toThrow();
  });
});

it("row 4f: exposes a read-only clientId without calling the token source", () => {
  let calls = 0;
  const source = () => {
    calls++;
    return "platform-token";
  };
  const configured = new WorkloadIdentity(source, { clientId: "acr_123" });
  const unconfigured = new WorkloadIdentity(source);

  expect(configured.clientId).toBe("acr_123");
  expect(unconfigured.clientId).toBeUndefined();
  expect(Reflect.set(configured, "clientId", "acr_other")).toBe(false);
  expect(calls).toBe(0);
});

describe("FileTokenSource", () => {
  it("uses an explicit path and returns the trimmed token", async () => {
    const file = makeTokenFile("projected-token\n");
    const source = new FileTokenSource({ tokenFilePath: file });

    await expect(source.identityToken()).resolves.toBe("projected-token");
  });

  it("throws a configuration error for a missing file", () => {
    try {
      new FileTokenSource({ tokenFilePath: "/does/not/exist" });
      fail("expected a configuration error");
    } catch (error) {
      expect(error).toBeInstanceOf(WorkloadIdentityConfigurationError);
      expect((error as WorkloadIdentityConfigurationError).source).toBe("file");
      expect((error as WorkloadIdentityConfigurationError).cause).toBeDefined();
    }
  });

  it.each(DEFAULT_FILE_TOKEN_ENV_VARS)("discovers the path from %s", async (envName) => {
    const file = makeTokenFile("discovered-token");
    process.env[envName] = file;

    const source = new FileTokenSource();

    await expect(source.identityToken()).resolves.toBe("discovered-token");
  });

  it("consults a custom env var first", async () => {
    process.env.CUSTOM_TOKEN_FILE = makeTokenFile("custom-token");
    process.env.KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE = makeTokenFile("default-token");

    const source = new FileTokenSource({ envVarName: "CUSTOM_TOKEN_FILE" });

    await expect(source.identityToken()).resolves.toBe("custom-token");
  });

  it("throws a configuration error without a path or env var", () => {
    expect(() => new FileTokenSource()).toThrow(WorkloadIdentityConfigurationError);
  });

  it("re-reads the file on every call", async () => {
    const file = makeTokenFile("initial-token");
    const source = new FileTokenSource({ tokenFilePath: file });

    fs.writeFileSync(file, "rotated-token");

    await expect(source.identityToken()).resolves.toBe("rotated-token");
  });

  it.each([
    [21, (path: string) => fs.writeFileSync(path, "")],
    [22, (path: string) => fs.rmSync(path)],
  ] as const)("row %i: invalidated file is retryable after construction", async (_row, invalidate) => {
    const file = makeTokenFile("initial-token");
    const source = new FileTokenSource({ tokenFilePath: file });

    invalidate(file);

    const failure = source.identityToken();
    await expect(failure).rejects.toThrow(WorkloadIdentityRuntimeError);
    await expect(failure).rejects.toMatchObject({ source: "file", retryable: true });
  });
});

describe("EKSWorkloadIdentity (deprecated)", () => {
  it("row 22: distinguishes a missing file at construction from a missing projected token at request time", async () => {
    const tokenFilePath = makeTokenFile("eks-token");
    const credential = new EKSWorkloadIdentity({ tokenFilePath });
    fs.rmSync(tokenFilePath);
    expect(() => new EKSWorkloadIdentity({ tokenFilePath })).toThrow(WorkloadIdentityConfigurationError);
    await expect(credential.prepareTokenExchangeRequest("subject-token", "resource")).rejects.toMatchObject({
      source: "file",
      retryable: true,
    });
  });
  it("is a WorkloadIdentity", () => {
    const file = makeTokenFile("eks-token");
    const credential = new EKSWorkloadIdentity({ tokenFilePath: file });

    expect(credential).toBeInstanceOf(WorkloadIdentity);
  });

  it("prepares the exchange request with the token file contents", async () => {
    const file = makeTokenFile("eks-token\n");
    const credential = new EKSWorkloadIdentity({ tokenFilePath: file });

    const request = await credential.prepareTokenExchangeRequest(
      "subject-token",
      "https://resource.example.com",
    );

    expect(request.clientAssertion).toBe("eks-token");
    expect(request.clientId).toBeUndefined();
  });

  it("does not discover the Azure variable", () => {
    // The deprecated EKS provider keeps the EKS-only discovery list; the AKS
    // variable is discovered only by FileTokenSource.
    process.env.AZURE_FEDERATED_TOKEN_FILE = makeTokenFile("azure-token");

    expect(() => new EKSWorkloadIdentity()).toThrow(WorkloadIdentityConfigurationError);
    expect(() => new FileTokenSource()).not.toThrow();
  });
});

describe("GCPMetadataTokenSource", () => {
  let server: http.Server;
  let metadataUrl: string;
  let handler: http.RequestListener;

  beforeAll((done) => {
    server = http.createServer((req, res) => handler(req, res));
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address && typeof address === "object") {
        metadataUrl = `http://127.0.0.1:${address.port}`;
      }
      done();
    });
  });

  afterAll((done) => {
    server.close(() => done());
  });

  it("requires an audience", () => {
    expect(() => new GCPMetadataTokenSource({ audience: "  " })).toThrow(
      WorkloadIdentityConfigurationError,
    );
  });

  it("sends the documented request shape and returns the trimmed token", async () => {
    let seenUrl = "";
    let seenFlavor: string | undefined;
    handler = (req, res) => {
      seenUrl = req.url ?? "";
      seenFlavor = req.headers["metadata-flavor"] as string;
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("gcp-identity-token\n");
    };

    const source = new GCPMetadataTokenSource({
      audience: "https://zone.example.com",
      metadataUrl,
    });

    await expect(source.identityToken()).resolves.toBe("gcp-identity-token");

    const url = new URL(seenUrl, metadataUrl);
    expect(url.pathname).toBe("/computeMetadata/v1/instance/service-accounts/default/identity");
    expect(url.searchParams.get("audience")).toBe("https://zone.example.com");
    expect(url.searchParams.get("format")).toBe("full");
    expect(seenFlavor).toBe("Google");
  });

  it.each([
    ["non-200 status", (res: http.ServerResponse) => { res.writeHead(404); res.end("not found"); }],
    ["empty body", (res: http.ServerResponse) => { res.writeHead(200); res.end("  \n"); }],
  ])("throws a runtime error on %s", async (_name, respond) => {
    handler = (_req, res) => respond(res);

    const source = new GCPMetadataTokenSource({
      audience: "https://zone.example.com",
      metadataUrl,
    });

    try {
      await source.identityToken();
      fail("expected a runtime error");
    } catch (error) {
      expect(error).toBeInstanceOf(WorkloadIdentityRuntimeError);
      expect((error as WorkloadIdentityRuntimeError).source).toBe("gcp-metadata");
      expect((error as WorkloadIdentityRuntimeError).retryable).toBe(false);
    }
  });

  it.each(["", '{"error":"invalid_client"}'])("row 20: retries a GCP 429 with body %s", async (body) => {
    handler = (_req, res) => { res.writeHead(429); res.end(body); };
    const source = new GCPMetadataTokenSource({ audience: "https://zone.example.com", metadataUrl });
    await expect(source.identityToken()).rejects.toMatchObject({ source: "gcp-metadata", retryable: true });
  });

  it("throws a runtime error with the cause when unreachable", async () => {
    handler = (_req, res) => res.destroy();
    const source = new GCPMetadataTokenSource({
      audience: "https://zone.example.com",
      metadataUrl,
      timeoutMs: 1000,
    });

    try {
      await source.identityToken();
      fail("expected a runtime error");
    } catch (error) {
      expect(error).toBeInstanceOf(WorkloadIdentityRuntimeError);
      expect((error as WorkloadIdentityRuntimeError).cause).toBeDefined();
      expect((error as WorkloadIdentityRuntimeError).retryable).toBe(true);
    }
  });

  it("does not mark an invalid metadata URL as retryable", async () => {
    const source = new GCPMetadataTokenSource({
      audience: "https://zone.example.com",
      metadataUrl: "https://[invalid",
    });

    const failure = source.identityToken();
    await expect(failure).rejects.toBeInstanceOf(WorkloadIdentityRuntimeError);
    await expect(failure).rejects.toMatchObject({
      source: "gcp-metadata",
      retryable: false,
    });
  });

  it.each([true, false])("classifies AbortError using the timeout signal (timed out: %s)", async (timedOut) => {
    const cause = Object.assign(new Error("The operation was aborted"), { name: "AbortError" });
    const fetchMock = jest.spyOn(globalThis, "fetch").mockImplementation(async (_url, options) => {
      if (!timedOut) throw cause;
      return new Promise((_, reject) => {
        options?.signal?.addEventListener("abort", () => reject(cause), { once: true });
      });
    });
    try {
      const source = new GCPMetadataTokenSource({
        audience: "https://zone.example.com",
        metadataUrl,
        timeoutMs: 10,
      });
      await expect(source.identityToken()).rejects.toMatchObject({
        source: "gcp-metadata",
        cause,
        retryable: timedOut,
      });
    } finally {
      fetchMock.mockRestore();
    }
  });
});

describe("FlyTokenSource", () => {
  let server: http.Server;
  let socketPath: string;
  let handler: http.RequestListener;

  beforeAll((done) => {
    // A short base dir keeps the socket path under the platform limit.
    socketPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "fly-")), "api.sock");
    server = http.createServer((req, res) => handler(req, res));
    server.listen(socketPath, () => done());
  });

  afterAll((done) => {
    server.close(() => done());
  });

  it("sends the documented request shape and returns the trimmed token", async () => {
    let seenMethod: string | undefined;
    let seenUrl: string | undefined;
    let seenContentType: string | undefined;
    let seenBody = "";
    handler = (req, res) => {
      seenMethod = req.method;
      seenUrl = req.url;
      seenContentType = req.headers["content-type"];
      req.on("data", (chunk) => {
        seenBody += chunk;
      });
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("fly-oidc-token\n");
      });
    };

    const source = new FlyTokenSource({
      audience: "https://zone.example.com",
      socketPath,
    });

    await expect(source.identityToken()).resolves.toBe("fly-oidc-token");
    expect(seenMethod).toBe("POST");
    expect(seenUrl).toBe("/v1/tokens/oidc");
    expect(seenContentType).toBe("application/json");
    expect(seenBody).toBe('{"aud":"https://zone.example.com"}');
  });

  it("sends an empty JSON object without an audience", async () => {
    let seenBody = "";
    handler = (req, res) => {
      req.on("data", (chunk) => {
        seenBody += chunk;
      });
      req.on("end", () => {
        res.writeHead(200);
        res.end("fly-oidc-token");
      });
    };

    const source = new FlyTokenSource({ socketPath });

    await expect(source.identityToken()).resolves.toBe("fly-oidc-token");
    expect(seenBody).toBe("{}");
  });

  it("throws a runtime error on a non-200 status", async () => {
    handler = (_req, res) => {
      res.writeHead(404);
      res.end("machine not found");
    };

    const source = new FlyTokenSource({ socketPath });

    try {
      await source.identityToken();
      fail("expected a runtime error");
    } catch (error) {
      expect(error).toBeInstanceOf(WorkloadIdentityRuntimeError);
      expect((error as WorkloadIdentityRuntimeError).source).toBe("fly");
      expect((error as WorkloadIdentityRuntimeError).retryable).toBe(false);
    }
  });

  it.each(["", '{"error":"invalid_client"}'])("row 20: retries a Fly 429 with body %s", async (body) => {
    handler = (_req, res) => { res.writeHead(429); res.end(body); };
    const source = new FlyTokenSource({ socketPath });
    await expect(source.identityToken()).rejects.toMatchObject({ source: "fly", retryable: true });
  });

  it("rejects with a retryable runtime error when the socket disconnects mid-response", async () => {
    handler = (req, res) => {
      res.writeHead(200, { "Content-Length": 100 });
      res.write("partial-token", () => req.socket.destroy());
    };
    const source = new FlyTokenSource({ socketPath });

    await expect(source.identityToken()).rejects.toMatchObject({
      name: "WorkloadIdentityRuntimeError",
      source: "fly",
      retryable: true,
      cause: { code: "ECONNRESET" },
    });
  });

  it("throws a runtime error with the cause when the socket is missing", async () => {
    const source = new FlyTokenSource({ socketPath: "/no/such/api.sock" });

    try {
      await source.identityToken();
      fail("expected a runtime error");
    } catch (error) {
      expect(error).toBeInstanceOf(WorkloadIdentityRuntimeError);
      expect((error as WorkloadIdentityRuntimeError).cause).toBeDefined();
      expect((error as WorkloadIdentityRuntimeError).retryable).toBe(true);
    }
  });
});
