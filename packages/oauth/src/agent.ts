import * as http from "node:http";
import * as path from "node:path";
import type { Clock } from "./deviceAuthorization.js";
import { systemClock } from "./deviceAuthorization.js";
import {
  AgentError,
  AgentResponseError,
  ConfigurationError,
  HTTPError,
  NetworkError,
} from "./errors.js";
import { isLoopbackHostname, urlOrigin } from "./origin.js";
import type { TokenResponse } from "./tokenExchange.js";

export {
  AgentError,
  AgentErrorCode,
  AgentResponseError,
  NetworkError,
  isApplicationNotFound,
  isAuthorizationRequired,
  isDeclined,
  isPrompterUnavailable,
  isRateLimited,
  isUnavailable,
} from "./errors.js";

/**
 * Anything that answers "a token for resource X with scopes S".
 * {@link AgentTokenSource} is the implementation over the local Keycard agent.
 */
export interface ResourceTokenSource {
  resourceToken(resource: string, options?: ResourceTokenOptions): Promise<TokenResponse>;
}

export interface ResourceTokenOptions {
  /** Scopes requested alongside the resource, sent as given. Default: none. */
  scopes?: readonly string[];
  /**
   * Aborts the call. Nothing else bounds it: the first request for an
   * approval waits for as long as the human takes to answer the prompt.
   */
  signal?: AbortSignal;
}

export interface AgentTokenSourceOptions {
  /**
   * Path of the agent's Unix socket. Default: `KEYCARD_SOCKET` in `env`, else
   * the `keycard agent` daemon's default socket.
   */
  socket?: string;
  /**
   * Where `KEYCARD_SOCKET` and the variables locating the default socket are
   * read from, on every call. Default: `process.env`.
   */
  env?: Readonly<Record<string, string | undefined>>;
  /** Name shown to the human in the approval prompt. Self-declared and unauthenticated. */
  workload?: string;
  /**
   * Identifier of the Keycard application the caller says it acts for, as set
   * on the application, not its public id. Self-declared and unauthenticated.
   */
  appId?: string;
  /** Organization id. Needed by the multi-zone daemon; ignored by a `keycard run` server. */
  org?: string;
  /** Zone id, set alongside `org`. */
  zone?: string;
  /** Reads the time `expiresIn` is computed against. Default: `systemClock`. */
  clock?: Pick<Clock, "now">;
}

const ISSUE_TOKEN_PATH = "/keycard.agent.v1.AgentService/IssueToken";
const MAX_ERROR_BODY_BYTES = 64 * 1024;
// Nothing checks who owns the socket, so its peer could stream an endless body.
const MAX_RESPONSE_BYTES = 1024 * 1024;

type SocketRule = "option" | "env" | "default";

interface ResolvedSocket {
  path: string;
  rule: SocketRule;
}

/**
 * A {@link ResourceTokenSource} that asks the Keycard agent on this machine
 * (`keycard run`'s per-session server, or the `keycard agent` daemon) to
 * issue the token, over its Unix socket. The application holds no
 * credential; the agent asks a human to approve each new request.
 *
 * Construction opens no connection and resolves nothing. Every
 * `resourceToken` call resolves the socket and sends one `IssueToken`
 * request; the agent caches tokens, this class does not.
 *
 * **Requires Node.js** (Unix domain sockets).
 */
export class AgentTokenSource implements ResourceTokenSource {
  #socket?: string;
  #env?: Readonly<Record<string, string | undefined>>;
  #workload: string;
  #appId?: string;
  #org?: string;
  #zone?: string;
  #clock: Pick<Clock, "now">;

  constructor(options?: AgentTokenSourceOptions) {
    this.#socket = options?.socket;
    this.#env = options?.env;
    this.#workload = options?.workload ?? "";
    this.#appId = options?.appId;
    this.#org = options?.org;
    this.#zone = options?.zone;
    this.#clock = options?.clock ?? systemClock;
  }

  /**
   * Asks the agent for a token for `resource` carrying `options.scopes`.
   *
   * Throws {@link ConfigurationError} for an empty resource, an `org` or
   * `zone` that is not printable ASCII, or an unresolvable socket, {@link NetworkError} when the agent cannot be
   * reached, {@link AgentError} when the agent refuses,
   * {@link AgentResponseError} for an unusable 200 response, and
   * {@link HTTPError} for any other non-200 response. Rejects with
   * `options.signal.reason` when the signal aborts, or an `AbortError` when
   * the signal (an `abort-controller` polyfill, say) carries no reason.
   */
  async resourceToken(resource: string, options?: ResourceTokenOptions): Promise<TokenResponse> {
    if (!resource) {
      throw new ConfigurationError("AgentTokenSource: resource is required");
    }
    // Both travel as headers, where node:http throws a bare TypeError on a
    // control byte and sends a non-ASCII id as Latin-1, not UTF-8.
    for (const [name, value] of [["org", this.#org], ["zone", this.#zone]] as const) {
      if (value && /[^\x20-\x7e]/.test(value)) {
        throw new ConfigurationError(`AgentTokenSource: ${name} must be printable ASCII`);
      }
    }
    const socket = resolveSocket(this.#socket, this.#env ?? process.env);

    const body: Record<string, unknown> = {
      resource,
      scopes: options?.scopes ? [...options.scopes] : [],
      workload: this.#workload,
    };
    // An agent that predates appId drops it, and an empty value is not a declaration.
    if (this.#appId) body.appId = this.#appId;

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Connect-Protocol-Version": "1",
    };
    if (this.#org) headers["Keycard-Org"] = this.#org;
    if (this.#zone) headers["Keycard-Zone"] = this.#zone;

    const linked = nativeSignal(options?.signal);
    let response: AgentResponse;
    try {
      response = await post(socket, headers, JSON.stringify(body), linked.signal);
    } finally {
      linked.release();
    }
    if (response.status !== 200) {
      throw errorFromResponse(response);
    }
    return this.#parseToken(response.body);
  }

  #parseToken(body: string): TokenResponse {
    let json: unknown;
    try {
      json = JSON.parse(body);
    } catch {
      throw new AgentResponseError("Keycard agent response is not JSON");
    }
    if (typeof json !== "object" || json === null || Array.isArray(json)) {
      throw new AgentResponseError("Keycard agent response is not a JSON object");
    }
    const { token, expiresAt, scopes } = json as Record<string, unknown>;

    if (typeof token !== "string" || !token) {
      throw new AgentResponseError("Keycard agent response has no token");
    }
    // The token may be an opaque third-party secret headed for an Authorization
    // header, which carries neither a control byte nor a character above U+00FF.
    if (/[\x00-\x1f\x7f]/.test(token)) {
      throw new AgentResponseError("Keycard agent token contains a control character");
    }
    if (/[^\x00-\xff]/.test(token)) {
      throw new AgentResponseError("Keycard agent token contains a character above U+00FF");
    }

    const result: TokenResponse = { accessToken: token, tokenType: "Bearer" };
    if (expiresAt !== undefined && expiresAt !== null) {
      const expiresAtMs = typeof expiresAt === "string" ? parseRFC3339(expiresAt) : undefined;
      if (expiresAtMs === undefined) {
        throw new AgentResponseError("Keycard agent response has an unparseable expiresAt");
      }
      result.expiresIn = Math.max(0, Math.floor((expiresAtMs - this.#clock.now()) / 1000));
    }
    // An absent, null or empty `scopes` means the grant is unknown, which is
    // all a current agent sends: IssueTokenResponse does not define it yet.
    // Anything else that is not an array of strings is an error: a grant the
    // SDK cannot read must not pass for one the agent did not report.
    if (scopes !== undefined && scopes !== null) {
      if (!Array.isArray(scopes) || !scopes.every((s) => typeof s === "string")) {
        throw new AgentResponseError("Keycard agent response has a scopes that is not an array of strings");
      }
      if (scopes.length > 0) result.scope = scopes;
    }
    return result;
  }
}

export interface ResourceTransportOptions {
  /** Mints the token. Required. */
  source: ResourceTokenSource;
  /** The resource indicator every request is authorized against. Required. */
  resource: string;
  /** Requested alongside `resource`. */
  scopes?: readonly string[];
  /** The `fetch` the authorized request is sent with. Default: the global `fetch`. */
  fetch?: typeof fetch;
}

/**
 * Returns a `fetch`-compatible function that sets
 * `Authorization: Bearer <token>` on every request to `resource`'s origin,
 * replacing any existing value, with a token from `source` for `resource`.
 * The resource is fixed, never derived from the request URL: use one
 * transport per resource.
 *
 * Only a request whose origin (scheme, host and port) matches `resource`'s
 * carries the token. A request to any other origin, or one whose URL does
 * not parse, is sent unchanged and the source is not called.
 *
 * Node's global `fetch` drops `Authorization` on a redirect to another
 * origin, as the Fetch standard requires. A replacement passed as
 * `options.fetch` may not, so through it a request to the resource's origin
 * with `init.redirect: "follow"` is refused before the source is called, and
 * one with `"manual"` or `"error"`, in `init` or on a `Request`, passes
 * through. Otherwise it is sent with `redirect: "manual"`. A `Request`'s own
 * `"follow"` is overridden rather than refused: it is the default, so an
 * explicit choice cannot be told from an unset one.
 *
 * The caller's `Request` and `init` are not modified. An error from the
 * source propagates as thrown, so the agent predicates apply to it, and the
 * request is not sent. The transport adds no timeout; `init.signal` bounds
 * both the token and the request.
 *
 * Throws {@link ConfigurationError} when `source` or `resource` is missing,
 * or when `resource` is not an `https` URL or an `http` URL on a loopback
 * host (`localhost`, `127.0.0.0/8` or `[::1]`).
 */
export function resourceTransport(options: ResourceTransportOptions): typeof fetch {
  if (!options?.source) {
    throw new ConfigurationError("resourceTransport: source is required");
  }
  if (!options.resource) {
    throw new ConfigurationError("resourceTransport: resource is required");
  }
  const { source, resource, scopes, fetch: send } = options;
  const origin = resourceOrigin(resource);

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    if (requestOrigin(input) !== origin) {
      return (send ?? fetch)(input, init);
    }

    // Read by shape, not `instanceof Request`: a Request from another class or
    // realm (node-fetch, the undici package, a vm context) fails that check,
    // and its headers and signal would be silently dropped.
    const request = typeof input === "string" || input instanceof URL ? undefined : (input as Partial<Request>);
    const sendInit: RequestInit = { ...init };
    if (send) {
      if (init?.redirect === "follow") {
        throw new ConfigurationError(
          'resourceTransport: redirect "follow" through options.fetch could carry the token to another origin; ' +
            'use "manual" or the global fetch',
        );
      }
      if (init?.redirect === undefined && (request?.redirect ?? "follow") === "follow") {
        sendInit.redirect = "manual";
      }
    }

    const linked = nativeSignal(init?.signal ?? request?.signal ?? undefined);
    let token: TokenResponse;
    try {
      token = await source.resourceToken(resource, { scopes, signal: linked.signal });
    } finally {
      linked.release();
    }

    // init.headers, when given, replaces the Request's headers, as fetch does.
    const headers = new Headers(init?.headers ?? request?.headers);
    headers.set("Authorization", `Bearer ${token.accessToken}`);
    sendInit.headers = headers;
    return (send ?? fetch)(input, sendInit);
  };
}

// Credential Placement's origin rule: an `http` resource must be loopback, so
// its token never crosses the network in the clear.
function resourceOrigin(resource: string): string {
  let url: URL;
  try {
    url = new URL(resource);
  } catch {
    throw new ConfigurationError("resourceTransport: resource must be an absolute https or http URL");
  }
  if ((url.protocol !== "https:" && url.protocol !== "http:") || !url.hostname) {
    throw new ConfigurationError("resourceTransport: resource must be an https or http URL with a host");
  }
  if (url.protocol === "http:" && !isLoopbackHostname(url.hostname)) {
    throw new ConfigurationError("resourceTransport: an http resource must be on a loopback host");
  }
  return url.origin;
}

function requestOrigin(input: RequestInfo | URL): string | undefined {
  // A Request (of any realm) carries `url`; a URL (of any realm) carries `href`.
  const href = typeof input === "string" ? input : ((input as { url?: unknown }).url ?? (input as { href?: unknown }).href);
  return typeof href === "string" ? urlOrigin(href) : undefined;
}

function resolveSocket(
  socket: string | undefined,
  env: Readonly<Record<string, string | undefined>>,
): ResolvedSocket {
  if (socket) return { path: socket, rule: "option" };

  const get = (name: string): string | undefined => env[name] || undefined;

  const fromEnv = get("KEYCARD_SOCKET");
  if (fromEnv) return { path: fromEnv, rule: "env" };

  if (process.platform === "win32") {
    throw new ConfigurationError(
      "No Keycard agent socket: set KEYCARD_SOCKET or pass socket. " +
        "The keycard agent daemon's default socket is a Unix socket and is not available on Windows.",
    );
  }
  return { path: path.join(defaultAgentDir(get), "agent.sock"), rule: "default" };
}

// Transcribes the Keycard CLI's Config.AgentSocketPath and runDir
// (config_unix.go) and xdgDir (config.go), minus their keycard.toml
// fallbacks and their directory creation.
function defaultAgentDir(get: (name: string) => string | undefined): string {
  const agentDir = get("KEYCARD_AGENT_DIR");
  if (agentDir) return agentDir;

  const runtimeDir = get("XDG_RUNTIME_DIR");
  if (runtimeDir) return path.join(runtimeDir, "keycard");

  const stateHome = get("XDG_STATE_HOME");
  if (stateHome) return path.join(stateHome, "keycard", "run");

  const home = get("KEYCARD_HOME") ?? get("HOME");
  if (!home) {
    throw new ConfigurationError(
      "No Keycard agent socket: KEYCARD_SOCKET is not set, and neither is HOME (or KEYCARD_HOME) " +
        "to locate the keycard agent daemon's default socket. Set KEYCARD_SOCKET or pass socket.",
    );
  }
  return path.join(home, ".local", "state", "keycard", "run");
}

function describeSocket({ path: socketPath, rule }: ResolvedSocket): string {
  switch (rule) {
    case "option":
      return `${socketPath} (from the socket option)`;
    case "env":
      return `${socketPath} (from KEYCARD_SOCKET)`;
    case "default":
      return `${socketPath} (the keycard agent daemon's default socket, as KEYCARD_SOCKET is not set)`;
  }
}

function networkError(socket: ResolvedSocket, cause: unknown): NetworkError {
  let message = `Cannot reach the Keycard agent at ${describeSocket(socket)}`;
  if (cause instanceof Error && cause.message) message += `: ${cause.message}`;
  if (socket.rule === "default") {
    message += ". Start the daemon with `keycard agent start`, or run this program under `keycard run`.";
  }
  return new NetworkError(message, { cause });
}

// A signal from elsewhere (the abort-controller polyfill node-fetch v2 uses,
// say) may lack throwIfAborted() and reason, so it is mirrored onto a native
// one: an abort then always rejects with an Error, never `undefined`. Call
// release() once the call settles so the caller's signal keeps no listener.
function nativeSignal(signal: AbortSignal | undefined): { signal: AbortSignal | undefined; release: () => void } {
  if (signal === undefined || signal instanceof AbortSignal) {
    return { signal, release: () => {} };
  }
  const shaped: Pick<AbortSignal, "aborted" | "addEventListener" | "removeEventListener"> & { reason?: unknown } = signal;
  const controller = new AbortController();
  // abort(undefined) gives the native AbortError, as a missing reason should.
  const onAbort = () => controller.abort(shaped.reason);
  if (shaped.aborted) {
    onAbort();
    return { signal: controller.signal, release: () => {} };
  }
  shaped.addEventListener("abort", onAbort);
  return { signal: controller.signal, release: () => shaped.removeEventListener("abort", onAbort) };
}

interface AgentResponse {
  status: number;
  body: string;
}

async function post(
  socket: ResolvedSocket,
  headers: Record<string, string>,
  payload: string,
  signal: AbortSignal | undefined,
): Promise<AgentResponse> {
  signal?.throwIfAborted();
  let status = 0;
  let limit = 0;
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    const response = await new Promise<http.IncomingMessage>((resolve, reject) => {
      http
        .request(
          {
            socketPath: socket.path,
            // The host is a placeholder the agent does not interpret.
            host: "localhost",
            path: ISSUE_TOKEN_PATH,
            method: "POST",
            headers,
            signal,
          },
          resolve,
        )
        .on("error", reject)
        .end(payload);
    });
    status = response.statusCode ?? 0;
    limit = status === 200 ? MAX_RESPONSE_BYTES : MAX_ERROR_BODY_BYTES;
    for await (const chunk of response as AsyncIterable<Buffer>) {
      chunks.push(chunk);
      size += chunk.length;
      if (size > limit) break;
    }
  } catch (error) {
    // node:http rejects with its own AbortError; callers expect the signal's reason, as fetch gives.
    if (signal?.aborted) throw signal.reason;
    throw networkError(socket, error);
  }
  if (size > limit && status === 200) {
    throw new AgentResponseError("Keycard agent response exceeds 1 MiB");
  }
  return { status, body: Buffer.concat(chunks).subarray(0, limit).toString("utf-8") };
}

function errorFromResponse(response: AgentResponse): Error {
  try {
    const json = JSON.parse(response.body) as unknown;
    if (typeof json === "object" && json !== null) {
      const { code, message } = json as Record<string, unknown>;
      if (typeof code === "string" && code) {
        return new AgentError(code, typeof message === "string" ? message : "");
      }
    }
  } catch {
    // Not a Connect error: fall through to the HTTP error.
  }
  return new HTTPError(`Keycard agent returned HTTP ${response.status}`, response.status);
}

const RFC3339 =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:([Zz])|([+-])(\d{2}):(\d{2}))$/;

/**
 * Parses an RFC 3339 timestamp with up to nine fractional digits into
 * milliseconds since the epoch. `Date.parse` is not used: it accepts formats RFC 3339 does not, and its
 * handling of more than three fractional digits is implementation-defined.
 */
function parseRFC3339(value: string): number | undefined {
  const match = RFC3339.exec(value);
  if (!match) return undefined;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  const [frac, z, sign, offsetHours, offsetMinutes] = match.slice(7);
  // RFC 3339 allows a leap second (60), which rolls into the next minute.
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60) return undefined;
  if (!z && (Number(offsetHours) > 23 || Number(offsetMinutes) > 59)) return undefined;

  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  if (date.getUTCDate() !== day) return undefined;
  date.setUTCHours(hour, minute, second, 0);

  // Truncated to whole milliseconds: a double near the current epoch cannot
  // hold nanoseconds, and rounding .999999999 up would add a second.
  const fraction = frac ? Number(frac.padEnd(3, "0").slice(0, 3)) : 0;
  const offset = z ? 0 : (sign === "-" ? -1 : 1) * (Number(offsetHours) * 60 + Number(offsetMinutes)) * 60_000;
  return date.getTime() + fraction - offset;
}
