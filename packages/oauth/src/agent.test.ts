import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { jest } from "@jest/globals";
import {
  AgentError,
  AgentErrorCode,
  AgentResponseError,
  AgentTokenSource,
  NetworkError,
  isApplicationNotFound,
  isAuthorizationRequired,
  isDeclined,
  isPrompterUnavailable,
  isRateLimited,
  isUnavailable,
  resourceTransport,
} from "./agent.js";
import type { ResourceTokenSource } from "./agent.js";
import { ConfigurationError, HTTPError } from "./errors.js";

// Test names carry the spec's row numbers (specs/delegated-access/
// local-agent-token-source.md, Unit Tests and Integration Tests). Every unit
// row runs against a fake agent on a real Unix socket: the SDK has no
// injectable client for node:http, so row 17's setup is every row's setup.

const ISSUE_TOKEN_PATH = "/keycard.agent.v1.AgentService/IssueToken";
const RESOURCE = "https://api.example.com";

interface SeenRequest {
  method?: string;
  url?: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

interface Reply {
  status?: number;
  body: unknown;
}

interface FakeAgent {
  socketPath: string;
  requests: SeenRequest[];
  reply: (request: SeenRequest) => Reply;
  close(): Promise<void>;
}

const tempDirs: string[] = [];

function tempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function startFakeAgent(socketPath?: string): Promise<FakeAgent> {
  const agent: FakeAgent = {
    socketPath: socketPath ?? path.join(tempDir("kca-"), "agent.sock"),
    requests: [],
    reply: () => ({ body: { token: "agent-token" } }),
    close: async () => {},
  };
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      const seen = { method: req.method, url: req.url, headers: req.headers, body };
      agent.requests.push(seen);
      const reply = agent.reply(seen);
      const payload =
        typeof reply.body === "string" || Buffer.isBuffer(reply.body) ? reply.body : JSON.stringify(reply.body);
      res.writeHead(reply.status ?? 200, { "Content-Type": "application/json" });
      res.end(payload);
    });
  });
  await new Promise<void>((resolve) => server.listen(agent.socketPath, resolve));
  agent.close = () => new Promise<void>((resolve) => server.close(() => resolve()));
  return agent;
}

const unixOnly = process.platform === "win32" ? describe.skip : describe;

async function withKeycardSocket<T>(value: string, fn: () => Promise<T>): Promise<T> {
  const saved = process.env.KEYCARD_SOCKET;
  process.env.KEYCARD_SOCKET = value;
  try {
    return await fn();
  } finally {
    if (saved === undefined) delete process.env.KEYCARD_SOCKET;
    else process.env.KEYCARD_SOCKET = saved;
  }
}

async function rejection(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("expected a rejection");
}

let agents: FakeAgent[] = [];
let servers: http.Server[] = [];

async function fakeAgent(socketPath?: string): Promise<FakeAgent> {
  const agent = await startFakeAgent(socketPath);
  agents.push(agent);
  return agent;
}

// An agent socket served by `handler` alone, closed after the test even when
// an assertion fails first.
async function rawAgent(handler: http.RequestListener): Promise<string> {
  const socketPath = path.join(tempDir("kca-"), "agent.sock");
  const server = http.createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(socketPath, resolve));
  return socketPath;
}

afterEach(async () => {
  await Promise.all(agents.map((a) => a.close()));
  agents = [];
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe("AgentTokenSource request", () => {
  it("1: sends one IssueToken POST with resource, scopes, and workload", async () => {
    const agent = await fakeAgent();
    const source = new AgentTokenSource({ socket: agent.socketPath, workload: "nightly-digest" });

    await source.resourceToken(RESOURCE, { scopes: ["read", "write"] });

    expect(agent.requests).toHaveLength(1);
    const [request] = agent.requests;
    expect(request.method).toBe("POST");
    expect(request.url).toBe(ISSUE_TOKEN_PATH);
    expect(request.headers["content-type"]).toBe("application/json");
    expect(request.headers["connect-protocol-version"]).toBe("1");
    expect(JSON.parse(request.body)).toStrictEqual({
      resource: RESOURCE,
      scopes: ["read", "write"],
      workload: "nightly-digest",
    });
  });

  it("1: sends an empty scopes list and an empty workload when unset", async () => {
    const agent = await fakeAgent();

    await new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE);

    expect(JSON.parse(agent.requests[0].body)).toStrictEqual({ resource: RESOURCE, scopes: [], workload: "" });
  });

  it("2: sends Keycard-Org and Keycard-Zone only when set", async () => {
    const agent = await fakeAgent();

    await new AgentTokenSource({ socket: agent.socketPath, org: "org_1", zone: "zone_1" }).resourceToken(RESOURCE);
    await new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE);
    await new AgentTokenSource({ socket: agent.socketPath, org: "", zone: "" }).resourceToken(RESOURCE);

    expect(agent.requests[0].headers["keycard-org"]).toBe("org_1");
    expect(agent.requests[0].headers["keycard-zone"]).toBe("zone_1");
    for (const request of agent.requests.slice(1)) {
      expect(request.headers).not.toHaveProperty("keycard-org");
      expect(request.headers).not.toHaveProperty("keycard-zone");
    }
  });

  it("3: sends appId only when set and non-empty", async () => {
    const agent = await fakeAgent();

    await new AgentTokenSource({ socket: agent.socketPath, appId: "incident-digest" }).resourceToken(RESOURCE);
    await new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE);
    await new AgentTokenSource({ socket: agent.socketPath, appId: "" }).resourceToken(RESOURCE);

    expect(JSON.parse(agent.requests[0].body).appId).toBe("incident-digest");
    expect(JSON.parse(agent.requests[1].body)).not.toHaveProperty("appId");
    expect(JSON.parse(agent.requests[2].body)).not.toHaveProperty("appId");
  });

  it("sends scopes as given, in order and with duplicates", async () => {
    const agent = await fakeAgent();

    await new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE, { scopes: ["b", "a", "b"] });

    expect(JSON.parse(agent.requests[0].body).scopes).toStrictEqual(["b", "a", "b"]);
  });

  it.each([
    ["org", { org: "\r\n" }],
    ["zone", { zone: "\r\n" }],
  ])("42: rejects a %s holding CRLF with a configuration error and sends nothing", async (_name, options) => {
    const agent = await fakeAgent();

    const error = await rejection(new AgentTokenSource({ socket: agent.socketPath, ...options }).resourceToken(RESOURCE));

    expect(error).toBeInstanceOf(ConfigurationError);
    expect(agent.requests).toHaveLength(0);
  });

  it.each([
    ["org", { org: "org_1\r\nX-Injected: 1" }],
    ["zone", { zone: "zone\x00" }],
    ["org", { org: "örg" }],
  ])("rejects a %s a header cannot carry with a configuration error and sends nothing", async (_name, options) => {
    const agent = await fakeAgent();

    const error = await rejection(new AgentTokenSource({ socket: agent.socketPath, ...options }).resourceToken(RESOURCE));

    expect(error).toBeInstanceOf(ConfigurationError);
    expect(agent.requests).toHaveLength(0);
  });

  it("4: sends the resource byte for byte, unnormalized", async () => {
    const agent = await fakeAgent();
    const resource = "HTTPS://API.Example.COM:443/a/./b/../c";

    await new AgentTokenSource({ socket: agent.socketPath }).resourceToken(resource);

    expect(JSON.parse(agent.requests[0].body).resource).toBe(resource);
  });

  it("5: rejects an empty resource with a configuration error and sends nothing", async () => {
    const agent = await fakeAgent();

    const error = await rejection(new AgentTokenSource({ socket: agent.socketPath }).resourceToken(""));

    expect(error).toBeInstanceOf(ConfigurationError);
    expect(agent.requests).toHaveLength(0);
  });

  it("5: rejects an empty resource before resolving the socket", async () => {
    const error = await rejection(new AgentTokenSource({ env: {} }).resourceToken(""));

    expect(error).toBeInstanceOf(ConfigurationError);
    expect((error as Error).message).toContain("resource");
  });

  it("18: sends two requests for the same resource and scopes", async () => {
    const agent = await fakeAgent();
    const source = new AgentTokenSource({ socket: agent.socketPath });

    await source.resourceToken(RESOURCE, { scopes: ["a"] });
    await source.resourceToken(RESOURCE, { scopes: ["a"] });

    expect(agent.requests).toHaveLength(2);
  });

  it("sends a non-ASCII body whole", async () => {
    const agent = await fakeAgent();

    await new AgentTokenSource({ socket: agent.socketPath, workload: "résumé-builder ✓" }).resourceToken(RESOURCE);

    expect(JSON.parse(agent.requests[0].body).workload).toBe("résumé-builder ✓");
  });

  it("a connection that fails mid-response is a network error", async () => {
    const socketPath = await rawAgent((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": "100" });
      res.write('{"token":');
      setTimeout(() => res.socket?.destroy(), 10);
    });

    const error = await rejection(new AgentTokenSource({ socket: socketPath }).resourceToken(RESOURCE));

    expect(error).toBeInstanceOf(NetworkError);
    expect((error as Error).message).toContain(socketPath);
  });

  // Never answers, like an agent waiting on an approval prompt. `received`
  // resolves once the request is in, and `closed` once its connection is.
  async function waitingAgent() {
    let received!: () => void;
    let closed!: () => void;
    const state = {
      received: new Promise<void>((resolve) => (received = resolve)),
      closed: new Promise<void>((resolve) => (closed = resolve)),
      socketPath: "",
    };
    state.socketPath = await rawAgent((req) => {
      req.socket.on("close", closed);
      received();
    });
    return state;
  }

  it("rejects with the signal's reason when aborted while the agent waits on a human, and drops the connection", async () => {
    const agent = await waitingAgent();
    const controller = new AbortController();
    const reason = new Error("caller gave up");

    const pending = new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE, { signal: controller.signal });
    await agent.received;
    controller.abort(reason);

    await expect(pending).rejects.toBe(reason);
    await agent.closed;
  });

  it("rejects with the default AbortError when aborted without a reason", async () => {
    const agent = await waitingAgent();
    const controller = new AbortController();

    const pending = new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE, { signal: controller.signal });
    await agent.received;
    controller.abort();

    await expect(pending).rejects.toBe(controller.signal.reason);
    expect((controller.signal.reason as Error).name).toBe("AbortError");
  });

  // The abort-controller polyfill node-fetch v2 uses: no throwIfAborted() and no reason.
  function polyfillSignal() {
    const listeners = new Set<() => void>();
    const signal = {
      aborted: false,
      addEventListener: (_type: string, listener: () => void) => void listeners.add(listener),
      removeEventListener: (_type: string, listener: () => void) => void listeners.delete(listener),
    };
    const abort = () => {
      signal.aborted = true;
      for (const listener of [...listeners]) listener();
    };
    return { signal: signal as unknown as AbortSignal, listeners, abort };
  }

  // Node's DOMException is an Error, but not of Jest's vm realm, so match by shape.
  function expectAbortError(error: unknown) {
    expect(error).toMatchObject({ name: "AbortError", message: expect.any(String) });
  }

  function polyfillTransport(socketPath: string) {
    const fetchMock = jest.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response("ok"));
    const send = resourceTransport({
      source: new AgentTokenSource({ socket: socketPath }),
      resource: RESOURCE,
      fetch: fetchMock as typeof fetch,
    });
    return { send, fetchMock };
  }

  it("mints with a polyfilled signal that never aborts, and removes its listener", async () => {
    const agent = await fakeAgent();
    const polyfill = polyfillSignal();

    const token = await new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE, { signal: polyfill.signal });

    expect(token.accessToken).toBe("agent-token");
    expect(polyfill.listeners.size).toBe(0);
  });

  it("sends through a resource transport with a polyfilled signal that never aborts, and removes its listener", async () => {
    const agent = await fakeAgent();
    const polyfill = polyfillSignal();
    const { send, fetchMock } = polyfillTransport(agent.socketPath);

    const response = await send(RESOURCE, { signal: polyfill.signal });

    expect(response.status).toBe(200);
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get("authorization")).toBe("Bearer agent-token");
    expect(polyfill.listeners.size).toBe(0);
  });

  it("rejects with an Error and sends nothing when a polyfilled signal is already aborted", async () => {
    const agent = await fakeAgent();
    const direct = polyfillSignal();
    const viaTransport = polyfillSignal();
    direct.abort();
    viaTransport.abort();
    const { send, fetchMock } = polyfillTransport(agent.socketPath);

    const errors = [
      await rejection(new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE, { signal: direct.signal })),
      await rejection(send(RESOURCE, { signal: viaTransport.signal })),
    ];

    for (const error of errors) expectAbortError(error);
    expect(agent.requests).toHaveLength(0);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects with an Error, not undefined, when a polyfilled signal aborts while the agent waits, and removes its listener", async () => {
    const agent = await waitingAgent();
    const polyfill = polyfillSignal();

    const pending = rejection(
      new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE, { signal: polyfill.signal }),
    );
    await agent.received;
    polyfill.abort();
    const error = await pending;

    expectAbortError(error);
    expect(polyfill.listeners.size).toBe(0);
    await agent.closed;
  });

  it("rejects through a resource transport with an Error when a polyfilled signal aborts while the agent waits", async () => {
    const agent = await waitingAgent();
    const polyfill = polyfillSignal();
    const { send, fetchMock } = polyfillTransport(agent.socketPath);

    const pending = rejection(send(RESOURCE, { signal: polyfill.signal }));
    await agent.received;
    polyfill.abort();
    const error = await pending;

    expectAbortError(error);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(polyfill.listeners.size).toBe(0);
    await agent.closed;
  });

  it("rejects with the signal's reason and sends nothing when the signal is already aborted", async () => {
    const agent = await fakeAgent();
    const reason = new Error("already gone");

    const error = await rejection(
      new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE, { signal: AbortSignal.abort(reason) }),
    );

    expect(error).toBe(reason);
    expect(agent.requests).toHaveLength(0);
  });
});

describe("AgentTokenSource socket resolution", () => {
  async function resolvedPath(source: AgentTokenSource): Promise<NetworkError> {
    const error = await rejection(source.resourceToken(RESOURCE));
    expect(error).toBeInstanceOf(NetworkError);
    return error as NetworkError;
  }

  it("6: dials socket over KEYCARD_SOCKET", async () => {
    const chosen = await fakeAgent();
    const other = await fakeAgent();

    await new AgentTokenSource({
      socket: chosen.socketPath,
      env: { KEYCARD_SOCKET: other.socketPath },
    }).resourceToken(RESOURCE);

    expect(chosen.requests).toHaveLength(1);
    expect(other.requests).toHaveLength(0);
  });

  it("41: an empty socket falls through to KEYCARD_SOCKET", async () => {
    const agent = await fakeAgent();

    await new AgentTokenSource({ socket: "", env: { KEYCARD_SOCKET: agent.socketPath } }).resourceToken(RESOURCE);

    expect(agent.requests).toHaveLength(1);
  });

  it("7: dials KEYCARD_SOCKET from env, not from the process environment", async () => {
    const fromEnv = await fakeAgent();
    const fromProcess = await fakeAgent();

    await withKeycardSocket(fromProcess.socketPath, () =>
      new AgentTokenSource({ env: { KEYCARD_SOCKET: fromEnv.socketPath } }).resourceToken(RESOURCE),
    );

    expect(fromEnv.requests).toHaveLength(1);
    expect(fromProcess.requests).toHaveLength(0);
  });

  it("7: reads the process environment when env is not given, on every call", async () => {
    const first = await fakeAgent();
    const second = await fakeAgent();
    const source = new AgentTokenSource();

    await withKeycardSocket(first.socketPath, () => source.resourceToken(RESOURCE));
    await withKeycardSocket(second.socketPath, () => source.resourceToken(RESOURCE));

    expect(first.requests).toHaveLength(1);
    expect(second.requests).toHaveLength(1);
  });

  unixOnly("default socket", () => {
    it.each([
      ["8", { KEYCARD_SOCKET: "", HOME: "/h" }, "/h/.local/state/keycard/run/agent.sock"],
      ["9", { HOME: "/h" }, "/h/.local/state/keycard/run/agent.sock"],
      ["10", { HOME: "/h", KEYCARD_HOME: "/k" }, "/k/.local/state/keycard/run/agent.sock"],
      ["11", { HOME: "/h", XDG_STATE_HOME: "/s" }, "/s/keycard/run/agent.sock"],
      ["12", { HOME: "/h", XDG_STATE_HOME: "/s", XDG_RUNTIME_DIR: "/r" }, "/r/keycard/agent.sock"],
      [
        "13",
        { HOME: "/h", XDG_STATE_HOME: "/s", XDG_RUNTIME_DIR: "/r", KEYCARD_AGENT_DIR: "/a" },
        "/a/agent.sock",
      ],
    ])("%s: resolves %j to %s", async (_row, env, expected) => {
      const error = await resolvedPath(new AgentTokenSource({ env }));

      expect(error.message).toContain(`${expected} (the keycard agent daemon's default socket`);
    });

    it("14: does not read keycard.toml", async () => {
      const project = tempDir("kcp-");
      fs.writeFileSync(path.join(project, "keycard.toml"), '[home]\ndir = "/elsewhere"\n\n[agent]\nDir = "/agentdir"\n');
      const cwd = process.cwd();
      process.chdir(project);
      try {
        const error = await resolvedPath(new AgentTokenSource({ env: { HOME: "/h" } }));

        expect(error.message).toContain("/h/.local/state/keycard/run/agent.sock");
      } finally {
        process.chdir(cwd);
      }
    });

    it("15: an empty env is a configuration error naming KEYCARD_SOCKET and HOME", async () => {
      const error = await rejection(new AgentTokenSource({ env: {} }).resourceToken(RESOURCE));

      expect(error).toBeInstanceOf(ConfigurationError);
      expect((error as Error).message).toContain("KEYCARD_SOCKET");
      expect((error as Error).message).toContain("HOME");
    });

    it("16: a failed connect names the path, suggests keycard agent start, and creates nothing", async () => {
      const home = tempDir("kch-");

      const error = await resolvedPath(new AgentTokenSource({ env: { HOME: home } }));

      expect(error.message).toContain(path.join(home, ".local/state/keycard/run/agent.sock"));
      expect(error.message).toContain("keycard agent start");
      expect(error.retryable).toBe(true);
      expect(error.cause).toBeDefined();
      expect(fs.readdirSync(home)).toHaveLength(0);
    });
  });

  it("names the rule that chose the socket in a network error, without suggesting the daemon", async () => {
    const missing = path.join(tempDir("kcm-"), "run-abc.sock");

    const fromOption = await resolvedPath(new AgentTokenSource({ socket: missing }));
    const fromEnv = await resolvedPath(new AgentTokenSource({ env: { KEYCARD_SOCKET: missing } }));

    expect(fromOption.message).toContain(`${missing} (from the socket option)`);
    expect(fromEnv.message).toContain(`${missing} (from KEYCARD_SOCKET)`);
    expect(fromOption.message).not.toContain("keycard agent start");
  });

  it("is a configuration error on Windows once the default socket is needed", async () => {
    const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
    Object.defineProperty(process, "platform", { value: "win32" });
    try {
      const error = await rejection(new AgentTokenSource({ env: { HOME: "/h" } }).resourceToken(RESOURCE));

      expect(error).toBeInstanceOf(ConfigurationError);
      expect((error as Error).message).toContain("KEYCARD_SOCKET");
    } finally {
      Object.defineProperty(process, "platform", platform);
    }
  });

  it("is inert at construction", () => {
    expect(() => new AgentTokenSource({ env: {} })).not.toThrow();
  });
});

describe("AgentTokenSource response", () => {
  async function mint(reply: Reply, options?: { clock?: { now(): number }; scopes?: string[] }) {
    const agent = await fakeAgent();
    agent.reply = () => reply;
    return new AgentTokenSource({ socket: agent.socketPath, clock: options?.clock }).resourceToken(RESOURCE, {
      scopes: options?.scopes,
    });
  }

  it("17: returns the token from a fake agent behind a real Unix socket", async () => {
    const token = await mint({ body: { token: "agent-token" } });

    expect(token.accessToken).toBe("agent-token");
    expect(token.tokenType).toBe("Bearer");
  });

  it("ignores unknown response keys", async () => {
    const token = await mint({ body: { token: "agent-token", future: { field: 1 } } });

    expect(token.accessToken).toBe("agent-token");
  });

  it("24: no expiresAt leaves expiresIn undefined", async () => {
    const token = await mint({ body: { token: "t" } });

    expect(token.expiresIn).toBeUndefined();
  });

  it("40: a null expiresAt leaves expiresIn undefined", async () => {
    const token = await mint({ body: { token: "t", expiresAt: null } });

    expect(token.expiresIn).toBeUndefined();
  });

  it("25: an expiresAt in the past gives expiresIn 0", async () => {
    const token = await mint({ body: { token: "t", expiresAt: "2001-01-01T00:00:00Z" } });

    expect(token.expiresIn).toBe(0);
  });

  it.each([
    ["2026-11-17T12:00:30.123456789Z", "2026-11-17T12:00:00.500Z", 29],
    ["2026-11-17T12:00:30.999999999Z", "2026-11-17T12:00:00Z", 30],
    ["2026-11-17T13:00:30.000000001+01:00", "2026-11-17T12:00:00Z", 30],
    ["2026-11-17T06:30:30-05:30", "2026-11-17T12:00:00Z", 30],
    ["2026-11-17t12:00:30z", "2026-11-17T12:00:00Z", 30],
    ["2026-11-17T12:00:30.5Z", "2026-11-17T12:00:00.400Z", 30],
    ["2026-12-31T23:59:60Z", "2026-12-31T23:59:00Z", 60],
  ])("26: parses %s against the injected clock at %s", async (expiresAt, now, expected) => {
    const token = await mint({ body: { token: "t", expiresAt } }, { clock: { now: () => Date.parse(now) } });

    expect(token.expiresIn).toBe(expected);
  });

  it.each([
    "tomorrow",
    "2026-11-17",
    "2026-11-17T12:00:00",
    "2026-11-17T12:00:00.1234567890Z",
    "2026-02-30T00:00:00Z",
    "2026-13-01T00:00:00Z",
    "2026-11-17T24:00:00Z",
    "2026-11-17T12:60:00Z",
    "2026-11-17T12:00:61Z",
    "2026-11-17T12:00:00+24:00",
    "2026-11-17T12:00:00+01:60",
    "2026-11-17T12:00:00+0100",
    1700000000,
  ])(
    "rejects an unparseable expiresAt %p",
    async (expiresAt) => {
      const error = await rejection(mint({ body: { token: "t", expiresAt } }));

      expect(error).toBeInstanceOf(AgentResponseError);
    },
  );

  it("27: reports the agent's scopes, not the request's", async () => {
    const token = await mint({ body: { token: "t", scopes: ["a", "b"] } }, { scopes: ["a"] });

    expect(token.scope).toStrictEqual(["a", "b"]);
  });

  it.each([
    ["absent", {}],
    ["null", { scopes: null }],
    ["empty", { scopes: [] }],
  ])("28: %s scopes leave scope absent, not the request's", async (_name, extra) => {
    const token = await mint({ body: { token: "t", ...extra } }, { scopes: ["a"] });

    expect(token).not.toHaveProperty("scope");
  });

  it.each([
    ["a string", "a b"],
    ["an array holding a non-string", ["a", 1]],
  ])("39: scopes that is %s is an AgentResponseError", async (_name, scopes) => {
    const error = await rejection(mint({ body: { token: "t", scopes } }));

    expect(error).toBeInstanceOf(AgentResponseError);
  });

  const predicates = {
    permission_denied: isDeclined,
    resource_exhausted: isRateLimited,
    failed_precondition: isPrompterUnavailable,
    unauthenticated: isAuthorizationRequired,
    not_found: isApplicationNotFound,
    unavailable: isUnavailable,
  };

  it.each(Object.values(AgentErrorCode))("29: a Connect error %s is an AgentError matching only its predicate", async (code) => {
    const error = await rejection(mint({ status: 403, body: { code, message: `agent says ${code}` } }));

    expect(error).toBeInstanceOf(AgentError);
    expect((error as AgentError).code).toBe(code);
    expect((error as AgentError).message).toBe(`agent says ${code}`);
    for (const [predicateCode, predicate] of Object.entries(predicates)) {
      expect([predicateCode, predicate(error)]).toStrictEqual([predicateCode, predicateCode === code]);
    }
  });

  it("30: the predicates match an agent error on the cause chain", () => {
    const agentError = new AgentError("permission_denied", "declined");
    const wrapped = Object.assign(new Error("minting failed"), {
      cause: Object.assign(new Error("inner"), { cause: agentError }),
    });

    expect(isDeclined(wrapped)).toBe(true);
    expect(isApplicationNotFound(wrapped)).toBe(false);
  });

  it("30: the predicates are false for other errors", () => {
    const cyclic: Error & { cause?: unknown } = new Error("cyclic");
    cyclic.cause = cyclic;

    expect(isDeclined(new Error("x"))).toBe(false);
    expect(isDeclined("permission_denied")).toBe(false);
    expect(isDeclined(cyclic)).toBe(false);
  });

  it.each([
    ["non-JSON", "upstream connect error"],
    ["JSON without code", { error: "boom" }],
    ["empty code", { code: "", message: "x" }],
  ])("31: a non-200 %s body is an HTTPError carrying the status", async (_name, body) => {
    const error = await rejection(mint({ status: 502, body }));

    expect(error).toBeInstanceOf(HTTPError);
    expect(error).not.toBeInstanceOf(AgentError);
    expect((error as HTTPError).status).toBe(502);
  });

  it("reads a bounded prefix of an error body", async () => {
    // Read whole, this body is a valid Connect error; only the bound turns it into unparseable JSON.
    const body = { code: "permission_denied", message: "x".repeat(100 * 1024) };

    const error = await rejection(mint({ status: 403, body }));

    expect(error).toBeInstanceOf(HTTPError);
    expect(error).not.toBeInstanceOf(AgentError);
  });

  it("reads a 200 body larger than the error bound whole", async () => {
    const token = "t".repeat(200 * 1024);

    expect((await mint({ body: { token } })).accessToken).toBe(token);
  });

  it("43: rejects a 200 body over 1 MiB without reading the rest", async () => {
    const error = await rejection(mint({ body: { token: "t".repeat(2 * 1024 * 1024) } }));

    expect(error).toBeInstanceOf(AgentResponseError);
  });

  it.each([
    ["an empty token", { token: "" }],
    ["a missing token", {}],
    ["a non-string token", { token: 42 }],
    ["a non-JSON body", "<html>"],
    ["a JSON array", "[]"],
  ])("32: a 200 with %s is an AgentResponseError", async (_name, body) => {
    const error = await rejection(mint({ body }));

    expect(error).toBeInstanceOf(AgentResponseError);
    expect((error as AgentResponseError).retryable).toBe(false);
  });

  it.each(["abc\r\ndef", "abc\x00", "abc\x7f", "\tabc"])("33: a token with a control character %j is rejected without echoing it", async (token) => {
    const error = await rejection(mint({ body: { token } }));

    expect(error).toBeInstanceOf(AgentResponseError);
    expect((error as Error).message).not.toContain(token);
  });

  it("rejects a token a header cannot carry without echoing it", async () => {
    const token = "tokĀen";

    const error = await rejection(mint({ body: { token } }));

    expect(error).toBeInstanceOf(AgentResponseError);
    expect((error as Error).message).not.toContain(token);
  });

  // Node decodes each invalid sequence to U+FFFD, which the U+00FF check rejects.
  it.each([
    ["a lone 0xff", [0xff]],
    ["a stray continuation byte", [0x80]],
    ["a truncated two-byte sequence", [0xc3]],
    ["an encoded surrogate", [0xed, 0xa0, 0x80]],
  ])("44: a token holding %s, not valid UTF-8, is an AgentResponseError", async (_name, bytes) => {
    const body = Buffer.concat([Buffer.from('{"token":"tok'), Buffer.from(bytes), Buffer.from('en"}')]);

    const error = await rejection(mint({ body }));

    expect(error).toBeInstanceOf(AgentResponseError);
  });

  it("accepts a token with Latin-1 bytes a header can carry", async () => {
    expect((await mint({ body: { token: "tokén" } })).accessToken).toBe("tokén");
  });

  it.each(Object.values(AgentErrorCode))("34: retryable for %s", (code) => {
    expect(new AgentError(code, "").retryable).toBe(["resource_exhausted", "unavailable"].includes(code));
  });
});

describe("resourceTransport", () => {
  function stubSource(token = "resource-token"): ResourceTokenSource & { calls: unknown[][]; signals: unknown[] } {
    const calls: unknown[][] = [];
    const signals: unknown[] = [];
    return {
      calls,
      signals,
      async resourceToken(resource, options) {
        calls.push([resource, options?.scopes]);
        signals.push(options?.signal);
        return { accessToken: token, tokenType: "Bearer" };
      },
    };
  }

  function recordingFetch() {
    return jest.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response("ok"));
  }

  it("35: sets Authorization: Bearer <token> from the source for the bound resource and scopes", async () => {
    const source = stubSource();
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source, resource: RESOURCE, scopes: ["read"], fetch: fetchMock as typeof fetch });

    await send("https://api.example.com/v1/things");

    expect(source.calls).toStrictEqual([[RESOURCE, ["read"]]]);
    const [input, init] = fetchMock.mock.calls[0];
    expect(input).toBe("https://api.example.com/v1/things");
    expect(new Headers(init?.headers).get("authorization")).toBe("Bearer resource-token");
  });

  it("35: replaces an existing Authorization header and keeps the others", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source: stubSource(), resource: RESOURCE, fetch: fetchMock as typeof fetch });

    await send("https://api.example.com", { headers: { Authorization: "Bearer old", Accept: "application/json" } });

    const headers = new Headers(fetchMock.mock.calls[0][1]?.headers);
    expect(headers.get("authorization")).toBe("Bearer resource-token");
    expect(headers.get("accept")).toBe("application/json");
  });

  it("36: a declined source error reaches the caller and no request is sent", async () => {
    const declined = new AgentError("permission_denied", "the human declined");
    const fetchMock = recordingFetch();
    const send = resourceTransport({
      source: { resourceToken: async () => Promise.reject(declined) },
      resource: RESOURCE,
      fetch: fetchMock as typeof fetch,
    });

    const error = await rejection(send("https://api.example.com"));

    expect(error).toBe(declined);
    expect(isDeclined(error)).toBe(true);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("37: requires a source, then a resource", () => {
    expect(() => resourceTransport({ resource: RESOURCE } as never)).toThrow(ConfigurationError);
    expect(() => resourceTransport({ source: stubSource(), resource: "" })).toThrow(ConfigurationError);
  });

  it("38: leaves the caller's Request and init unchanged", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source: stubSource(), resource: RESOURCE, fetch: fetchMock as typeof fetch });
    const request = new Request("https://api.example.com", { headers: { Authorization: "Bearer old", "X-Trace": "1" } });
    const initHeaders = { "X-Init": "1" };
    const init: RequestInit = { method: "GET", headers: initHeaders };

    await send(request);
    await send("https://api.example.com", init);

    expect(request.headers.get("authorization")).toBe("Bearer old");
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get("x-trace")).toBe("1");
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get("authorization")).toBe("Bearer resource-token");
    expect(fetchMock.mock.calls[0][0]).toBe(request);
    expect(init).toStrictEqual({ method: "GET", headers: { "X-Init": "1" } });
    expect(init.headers).toBe(initHeaders);
  });

  it("hands the source init.signal over the Request's, else the Request's", async () => {
    const source = stubSource();
    const send = resourceTransport({ source, resource: RESOURCE, fetch: recordingFetch() as typeof fetch });
    const fromRequest = new AbortController();
    const fromInit = new AbortController();
    const request = new Request("https://api.example.com", { signal: fromRequest.signal });

    await send(request);
    await send(request, { signal: fromInit.signal });

    // A Request carries a signal that follows its init's, not the same object.
    const [first, second] = source.signals as AbortSignal[];
    fromRequest.abort();
    expect(first.aborted).toBe(true);
    expect(second).toBe(fromInit.signal);
  });

  // A Request from node-fetch, the undici package or another realm fails `instanceof Request`.
  function foreignRequest(signal?: AbortSignal) {
    return {
      url: "https://api.example.com",
      method: "POST",
      headers: new Map([
        ["Authorization", "Bearer old"],
        ["Content-Type", "application/json"],
        ["X-Trace", "1"],
      ]),
      signal,
    };
  }

  it("keeps a foreign Request's headers and replaces its Authorization", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source: stubSource(), resource: RESOURCE, fetch: fetchMock as typeof fetch });
    const request = foreignRequest();

    await send(request as unknown as Request);

    const [input, init] = fetchMock.mock.calls[0];
    const headers = new Headers(init?.headers);
    expect(input).toBe(request);
    expect(headers.get("authorization")).toBe("Bearer resource-token");
    expect(headers.get("content-type")).toBe("application/json");
    expect(headers.get("x-trace")).toBe("1");
    expect(request.headers.get("Authorization")).toBe("Bearer old");
  });

  it("aborts the token wait when a foreign Request's signal aborts", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({
      source: {
        resourceToken: (_resource, options) =>
          new Promise((_resolve, reject) => {
            options?.signal?.addEventListener("abort", () => reject(options.signal?.reason));
          }),
      },
      resource: RESOURCE,
      fetch: fetchMock as typeof fetch,
    });
    const controller = new AbortController();
    const reason = new Error("caller gave up");

    const pending = rejection(send(foreignRequest(controller.signal) as unknown as Request));
    controller.abort(reason);

    expect(await pending).toBe(reason);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("replaces a Request's headers with init.headers, as fetch does", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source: stubSource(), resource: RESOURCE, fetch: fetchMock as typeof fetch });

    await send(new Request("https://api.example.com", { headers: { "X-Trace": "1" } }), { headers: { Accept: "text/plain" } });

    const headers = new Headers(fetchMock.mock.calls[0][1]?.headers);
    expect(headers.get("x-trace")).toBeNull();
    expect(headers.get("accept")).toBe("text/plain");
  });

  it("forwards the caller's other init fields", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source: stubSource(), resource: RESOURCE, fetch: fetchMock as typeof fetch });

    await send("https://api.example.com", { method: "POST", body: "payload", redirect: "manual" });

    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: "POST", body: "payload", redirect: "manual" });
  });

  it("uses the global fetch by default", async () => {
    const originalFetch = globalThis.fetch;
    const fetchMock = recordingFetch();
    globalThis.fetch = fetchMock as typeof fetch;
    try {
      await resourceTransport({ source: stubSource(), resource: RESOURCE })("https://api.example.com");
    } finally {
      globalThis.fetch = originalFetch;
    }

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][1]).not.toHaveProperty("redirect");
  });

  it("45: attaches the token to the resource's origin, comparing host without case and the default port as absent", async () => {
    const source = stubSource();
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source, resource: "https://API.example", fetch: fetchMock as typeof fetch });

    await send("https://api.example/x");
    await send(new URL("https://api.example:443/y"));

    expect(source.calls).toHaveLength(2);
    for (const [, init] of fetchMock.mock.calls) {
      expect(new Headers(init?.headers).get("authorization")).toBe("Bearer resource-token");
    }
  });

  it.each(["https://other.example/x", "http://api.example/x", "https://api.example:8443/x"])(
    "46: sends a request to %s unchanged without calling the source",
    async (url) => {
      const source = stubSource();
      const fetchMock = recordingFetch();
      const send = resourceTransport({ source, resource: "https://api.example", fetch: fetchMock as typeof fetch });
      const init: RequestInit = { headers: { Authorization: "Bearer app" } };

      await send(url, init);

      expect(source.calls).toHaveLength(0);
      expect(fetchMock.mock.calls[0][0]).toBe(url);
      expect(fetchMock.mock.calls[0][1]).toBe(init);
      expect(new Headers(init.headers).get("authorization")).toBe("Bearer app");
    },
  );

  it("46: sends a foreign Request to another origin unchanged without calling the source", async () => {
    const source = stubSource();
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source, resource: "https://other.example", fetch: fetchMock as typeof fetch });
    const request = foreignRequest();

    await send(request as unknown as Request);

    expect(source.calls).toHaveLength(0);
    expect(fetchMock.mock.calls[0]).toStrictEqual([request, undefined]);
  });

  it("47: refuses an http resource on a non-loopback host", () => {
    const source = stubSource();

    expect(() => resourceTransport({ source, resource: "http://api.example" })).toThrow(ConfigurationError);
    expect(source.calls).toHaveLength(0);
  });

  it.each(["http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000"])(
    "48: attaches the token to the loopback http resource %s",
    async (resource) => {
      const fetchMock = recordingFetch();
      const send = resourceTransport({ source: stubSource(), resource, fetch: fetchMock as typeof fetch });

      await send(`${resource}/x`);

      expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get("authorization")).toBe("Bearer resource-token");
    },
  );

  it.each(["urn:example:api", "api.example"])("49: refuses the resource %s", (resource) => {
    expect(() => resourceTransport({ source: stubSource(), resource })).toThrow(ConfigurationError);
  });

  it("50: sends one Authorization header in place of the request's two", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source: stubSource(), resource: RESOURCE, fetch: fetchMock as typeof fetch });

    await send(RESOURCE, {
      headers: [
        ["Authorization", "Bearer one"],
        ["Authorization", "Bearer two"],
      ],
    });

    const sent = [...new Headers(fetchMock.mock.calls[0][1]?.headers)].filter(([name]) => name === "authorization");
    expect(sent).toStrictEqual([["authorization", "Bearer resource-token"]]);
  });

  it("53: through a replacement fetch, an unset redirect mode is sent as manual, a Request's included", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source: stubSource(), resource: RESOURCE, fetch: fetchMock as typeof fetch });

    await send(RESOURCE);
    await send(new Request(RESOURCE));

    expect(fetchMock.mock.calls.map(([, init]) => init?.redirect)).toStrictEqual(["manual", "manual"]);
  });

  it("53: through a replacement fetch, init redirect follow is a configuration error before the source is called", async () => {
    const source = stubSource();
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source, resource: RESOURCE, fetch: fetchMock as typeof fetch });

    const error = await rejection(send(RESOURCE, { redirect: "follow" }));

    expect(error).toBeInstanceOf(ConfigurationError);
    expect(source.calls).toHaveLength(0);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("through a replacement fetch, init redirect manual and error pass through", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source: stubSource(), resource: RESOURCE, fetch: fetchMock as typeof fetch });

    await send(RESOURCE, { redirect: "manual" });
    await send(RESOURCE, { redirect: "error" });

    expect(fetchMock.mock.calls.map(([, init]) => init?.redirect)).toStrictEqual(["manual", "error"]);
  });

  it("through a replacement fetch, a Request's own redirect manual or error passes through", async () => {
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source: stubSource(), resource: RESOURCE, fetch: fetchMock as typeof fetch });

    await send(new Request(RESOURCE, { redirect: "error" }));
    await send(new Request(RESOURCE, { redirect: "manual" }));

    // The mode fetch applies: init's when set, else the Request's.
    const modes = fetchMock.mock.calls.map(([input, init]) => init?.redirect ?? (input as Request).redirect);
    expect(modes).toStrictEqual(["error", "manual"]);
  });

  it("through a replacement fetch, sends init redirect follow to another origin unchanged", async () => {
    const source = stubSource();
    const fetchMock = recordingFetch();
    const send = resourceTransport({ source, resource: RESOURCE, fetch: fetchMock as typeof fetch });
    const init: RequestInit = { redirect: "follow" };

    await send("https://other.example/x", init);

    expect(source.calls).toHaveLength(0);
    expect(fetchMock.mock.calls[0][1]).toBe(init);
  });

  describe("redirects through the global fetch", () => {
    const servers: http.Server[] = [];

    async function listen(handler: http.RequestListener): Promise<string> {
      const server = http.createServer(handler);
      servers.push(server);
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    }

    afterEach(async () => {
      await Promise.all(servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))));
    });

    it("51: a redirect to another origin arrives without Authorization", async () => {
      const seen: (string | undefined)[] = [];
      const other = await listen((req, res) => {
        seen.push(req.headers.authorization);
        res.end("ok");
      });
      const resource = await listen((_req, res) => {
        res.writeHead(302, { Location: `${other}/x` });
        res.end();
      });

      const response = await resourceTransport({ source: stubSource(), resource })(`${resource}/start`);

      expect(response.status).toBe(200);
      expect(seen).toStrictEqual([undefined]);
    });

    it("52: a redirect within the resource's origin keeps Authorization", async () => {
      const seen: [string | undefined, string | undefined][] = [];
      const resource = await listen((req, res) => {
        seen.push([req.url, req.headers.authorization]);
        if (req.url === "/start") res.writeHead(302, { Location: "/next" });
        res.end("ok");
      });

      const response = await resourceTransport({ source: stubSource(), resource })(`${resource}/start`);

      expect(response.status).toBe(200);
      expect(seen).toStrictEqual([
        ["/start", "Bearer resource-token"],
        ["/next", "Bearer resource-token"],
      ]);
    });
  });
});

// The SDK-observable half of the spec's Integration Tests, against a fake
// agent. What only a live agent and zone can show (the prompt, the agent's
// cache, the token's claims and signature) is left to the hand-run example.
describe("integration against a fake agent", () => {
  let resourceServer: http.Server;
  let resourceUrl: string;
  let seenAuthorization: (string | undefined)[];

  beforeEach(async () => {
    seenAuthorization = [];
    resourceServer = http.createServer((req, res) => {
      seenAuthorization.push(req.headers.authorization);
      res.writeHead(req.headers.authorization === "Bearer agent-token" ? 200 : 401);
      res.end();
    });
    await new Promise<void>((resolve) => resourceServer.listen(0, "127.0.0.1", resolve));
    const address = resourceServer.address() as { port: number };
    resourceUrl = `http://127.0.0.1:${address.port}/`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => resourceServer.close(() => resolve()));
  });

  it("1: mints with no application credential in the process", async () => {
    const agent = await fakeAgent();

    const token = await new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE);

    expect(token.accessToken).toBe("agent-token");
    expect(agent.requests[0].headers).not.toHaveProperty("authorization");
  });

  it("2, 3: sends through a resource transport, reaching the agent on every call", async () => {
    const agent = await fakeAgent();
    const source = new AgentTokenSource({ socket: agent.socketPath });

    await source.resourceToken(RESOURCE);
    await source.resourceToken(RESOURCE);
    const response = await resourceTransport({ source, resource: resourceUrl })(resourceUrl);

    expect(response.status).toBe(200);
    expect(seenAuthorization).toStrictEqual(["Bearer agent-token"]);
    expect(agent.requests).toHaveLength(3);
  });

  it("4: a declined prompt is isDeclined", async () => {
    const agent = await fakeAgent();
    agent.reply = () => ({ status: 403, body: { code: "permission_denied", message: "declined" } });

    const error = await rejection(new AgentTokenSource({ socket: agent.socketPath }).resourceToken(RESOURCE, { scopes: ["new"] }));

    expect(isDeclined(error)).toBe(true);
  });

  it("5: an unknown appId is isApplicationNotFound", async () => {
    const agent = await fakeAgent();
    agent.reply = () => ({ status: 404, body: { code: "not_found", message: "no application nope" } });

    const error = await rejection(new AgentTokenSource({ socket: agent.socketPath, appId: "nope" }).resourceToken(RESOURCE));

    expect(isApplicationNotFound(error)).toBe(true);
  });

  it("6: declares appId to the agent", async () => {
    const agent = await fakeAgent();

    await new AgentTokenSource({ socket: agent.socketPath, appId: "urn:app:zazu" }).resourceToken(RESOURCE);

    expect(JSON.parse(agent.requests[0].body).appId).toBe("urn:app:zazu");
  });

  unixOnly("default socket", () => {
    // The socket path has to fit sockaddr_un (104 bytes on macOS).
    function home(): string {
      return fs.mkdtempSync(path.join(os.tmpdir().length > 40 ? "/tmp" : os.tmpdir(), "kc-"));
    }

    it("7: reaches a daemon at the default socket under HOME, with org and zone", async () => {
      const dir = home();
      tempDirs.push(dir);
      const runDir = path.join(dir, ".local/state/keycard/run");
      fs.mkdirSync(runDir, { recursive: true });
      const agent = await fakeAgent(path.join(runDir, "agent.sock"));

      const token = await new AgentTokenSource({ env: { HOME: dir }, org: "org_1", zone: "zone_1" }).resourceToken(RESOURCE);

      expect(token.accessToken).toBe("agent-token");
      expect(agent.requests[0].headers["keycard-org"]).toBe("org_1");
      expect(agent.requests[0].headers["keycard-zone"]).toBe("zone_1");
    });

    it("8: a stopped daemon is a network error naming the default socket", async () => {
      const dir = home();
      tempDirs.push(dir);

      const error = await rejection(new AgentTokenSource({ env: { HOME: dir }, org: "org_1", zone: "zone_1" }).resourceToken(RESOURCE));

      expect(error).toBeInstanceOf(NetworkError);
      expect((error as Error).message).toContain(path.join(dir, ".local/state/keycard/run/agent.sock"));
      expect((error as Error).message).toContain("keycard agent start");
    });
  });
});
