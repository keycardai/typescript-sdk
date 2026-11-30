import { OAuthError } from "./errors.js";
import { omitWhenPrinted } from "./printed.js";
import type { TokenResponse } from "./tokenExchange.js";

export type CredentialPlacementReason =
  | "unsupported_token_type" | "invalid_method" | "invalid_credential"
  | "invalid_origin" | "redirect_refused";

export class CredentialPlacementError extends OAuthError {
  declare readonly reason: CredentialPlacementReason;

  constructor(reason: CredentialPlacementReason, message: string) {
    super(reason, message, undefined, { reason, retryable: false });
    this.name = "CredentialPlacementError";
  }
}

export interface CredentialField {
  readonly in: "header" | "query" | "cookie";
  readonly name: string;
  readonly value: string;
}

export type CredentialPlacement = readonly CredentialField[];

export interface PlaceCredentialOptions {
  allowHeader?: (name: string) => boolean;
}

export interface ApplyCredentialOptions extends PlaceCredentialOptions {
  allowRedirect?: (fromUrl: URL, toUrl: URL) => boolean;
}

type PlacementToken = Partial<Pick<TokenResponse, "tokenType" | "userId" | "username" | "method">>
  & Pick<TokenResponse, "accessToken">;
type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const blockedHeaders = new Set([
  "connection", "proxy-connection", "keep-alive", "te", "trailer", "transfer-encoding",
  "upgrade", "proxy-authenticate", "proxy-authorization", "content-length",
  "content-type", "content-encoding", "expect", "host", "forwarded", "cookie",
]);
const invalidTokenChar = /[^!#$%&'*+.^_\x60|~0-9a-zA-Z-]/;
const invalidCookieChar = /[^\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]/;
const types = new Map([
  ["bearer", "Bearer"], ["basic", "Basic"],
  ["keycard-api-key", "Keycard-API-Key"], ["keycard-password", "Keycard-Password"],
]);
const redirectStatuses = new Set([301, 302, 303, 307, 308]);

export function defaultAllowHeader(name: string): boolean {
  name = name.toLowerCase();
  return !blockedHeaders.has(name) && !name.startsWith("x-forwarded-") && !name.startsWith("sec-");
}

export function defaultAllowRedirect(fromUrl: URL | string, toUrl: URL | string): boolean {
  const from = new URL(fromUrl);
  const to = new URL(toUrl);
  return from.protocol === to.protocol && from.host === to.host;
}

function field(where: CredentialField["in"], name: string, value: string): CredentialField {
  return Object.freeze(omitWhenPrinted({ in: where, name, value }, "CredentialField", ["value"]));
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validHeader(value: string): boolean {
  return !/[^ -~\t]|^[ \t]|[ \t]$/.test(value);
}

function tokenType(token: PlacementToken): string | undefined {
  return types.get((token.tokenType ?? "").toLowerCase() || "bearer");
}

function methodField(
  method: unknown, value: string, type: string,
  allowHeader: NonNullable<PlaceCredentialOptions["allowHeader"]>, apiKey: boolean,
): CredentialField {
  const badMethod = (rule: string) => new CredentialPlacementError("invalid_method", type + ": " + rule);
  if (!record(method) || !Object.prototype.hasOwnProperty.call(method, "in")
      || !Object.prototype.hasOwnProperty.call(method, "name")
      || Object.keys(method).some((key) => key !== "in" && key !== "name" && !(apiKey && key === "scheme_parameter"))) {
    throw badMethod("method has missing or unexpected members");
  }
  const { in: where, name, scheme_parameter: parameter } = method;
  const hasParameter = Object.prototype.hasOwnProperty.call(method, "scheme_parameter");
  if (hasParameter && where !== "scheme") throw badMethod("scheme_parameter requires a scheme");
  if (typeof name !== "string" || !name) throw badMethod("method name must be a nonempty string");
  if (where === "query") return field("query", name, value);
  if (invalidTokenChar.test(name)) throw badMethod("method name is not an HTTP token");
  if (where === "header") {
    if (!allowHeader(name)) throw badMethod("header is not allowed");
  } else if (apiKey && where === "cookie") {
    if (invalidCookieChar.test(value)) {
      throw new CredentialPlacementError("invalid_credential", type + ": invalid cookie value");
    }
    return field("cookie", name, value);
  } else if (apiKey && where === "scheme") {
    if (hasParameter && (typeof parameter !== "string" || !parameter || invalidTokenChar.test(parameter))) {
      throw badMethod("scheme_parameter is not an HTTP token");
    }
  } else {
    throw badMethod("method location is not supported");
  }
  if (!validHeader(value)) throw new CredentialPlacementError("invalid_credential", type + ": invalid header value");
  return where === "scheme"
    ? field("header", "Authorization", name + " " + (hasParameter ? String(parameter) + "=" : "") + value)
    : field("header", name, value);
}

/** Validate a token response and return its placement without sending a request. */
export function placeCredential(token: PlacementToken, options: PlaceCredentialOptions = {}): CredentialPlacement {
  const type = tokenType(token);
  if (!type) {
    const wire = token.tokenType;
    const label = wire && wire.length <= 80 && ![token.accessToken, token.userId, token.username].some(
      (secret) => secret && wire.includes(secret),
    ) ? ": " + JSON.stringify(wire) : "";
    throw new CredentialPlacementError("unsupported_token_type", "Unsupported token type" + label);
  }
  const value = token.accessToken;
  if (typeof value !== "string" || !value) {
    throw new CredentialPlacementError("invalid_credential", type + ": access token is missing or empty");
  }
  if (type === "Bearer") {
    if (!validHeader(value)) throw new CredentialPlacementError("invalid_credential", type + ": invalid header value");
    return Object.freeze([field("header", "Authorization", "Bearer " + value)]);
  }
  if (type === "Basic") {
    if (typeof token.userId !== "string" || token.userId.includes(":")) {
      throw new CredentialPlacementError("invalid_credential", type + ": user ID is missing or contains a colon");
    }
    let bytes = "";
    for (const byte of new TextEncoder().encode(token.userId + ":" + value)) bytes += String.fromCharCode(byte);
    return Object.freeze([field("header", "Authorization", "Basic " + btoa(bytes))]);
  }
  const allowHeader = options.allowHeader ?? defaultAllowHeader;
  const method = token.method;
  if (type === "Keycard-API-Key") return Object.freeze([methodField(method, value, type, allowHeader, true)]);
  if (!record(method) || Object.keys(method).length !== 2
      || !Object.prototype.hasOwnProperty.call(method, "username")
      || !Object.prototype.hasOwnProperty.call(method, "password")) {
    throw new CredentialPlacementError("invalid_method", type + ": method needs username and password entries");
  }
  if (typeof token.username !== "string" || !token.username) {
    throw new CredentialPlacementError("invalid_credential", type + ": username is missing or empty");
  }
  const user = methodField(method.username, token.username, type, allowHeader, false);
  const password = methodField(method.password, value, type, allowHeader, false);
  if (user.in === password.in && user.name.toLowerCase() === password.name.toLowerCase()) {
    throw new CredentialPlacementError("invalid_method", type + ": method entries target the same field");
  }
  return Object.freeze([user, password]);
}

function originUrl(value: URL | string): URL | undefined {
  try {
    const url = new URL(value);
    const loopback = url.hostname === "localhost" || url.hostname === "[::1]"
      || /^127\.\d+\.\d+\.\d+$/.test(url.hostname);
    if (url.protocol === "https:" || (url.protocol === "http:" && loopback)) return url;
  } catch {
    return undefined;
  }
  return undefined;
}

function setFields(url: URL, headers: Headers, placement: CredentialPlacement, add: boolean): void {
  if (add) headers.delete("authorization");
  const query = placement.filter((field) => field.in === "query");
  if (query.length) {
    const raw = url.search ? url.search.slice(1).split("&") : [];
    const remaining = raw.filter((part) => {
      const name = new URLSearchParams("_=" + part.split("=", 1)[0]).get("_");
      return !query.some((field) => field.name === name);
    });
    if (add) remaining.push(new URLSearchParams(query.map(({ name, value }) => [name, value])).toString());
    url.search = remaining.join("&");
  }
  for (const { in: where, name, value } of placement) {
    if (where === "header") {
      if (add) headers.set(name, value);
      else headers.delete(name);
    } else if (where === "cookie") {
      const parts = (headers.get("cookie") ?? "").split(/[;,]/)
        .filter((part) => part.trim() && part.split("=", 1)[0].trim() !== name);
      if (add) parts.push(" " + name + "=" + value);
      if (parts.length) headers.set("cookie", parts.join(";").trimStart());
      else headers.delete("cookie");
    }
  }
}

function outbound(request: Request, url: URL, headers: Headers, method: string, body: ReadableStream | null): Request {
  const init: RequestInit & { duplex: "half" } = {
    method, headers, body, redirect: "manual", duplex: "half", signal: request.signal,
    cache: request.cache, credentials: request.credentials, integrity: request.integrity,
    keepalive: request.keepalive, mode: request.mode, referrer: request.referrer,
    referrerPolicy: request.referrerPolicy,
  };
  return new Request(url, init);
}

function safeResponse(response: Response, redirected: boolean): Response {
  const source = response.body;
  if (!source && !redirected) return response;
  if (response.status === 0) return response;
  const body = source && new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const reader = source.getReader();
        try {
          const result = await reader.read();
          if (result.done) controller.close();
          else controller.enqueue(result.value);
        } finally {
          reader.releaseLock();
        }
      } catch {
        controller.error(new TypeError("Credential placement: HTTP response failed"));
      }
    },
    async cancel() {
      try { await source.cancel(); } catch {
        throw new TypeError("Credential placement: HTTP response failed");
      }
    },
  });
  const safe = new Response(body, { headers: response.headers, status: response.status, statusText: response.statusText });
  const annotate = (result: Response): Response => Object.defineProperties(result, {
    headers: { value: response.headers },
    redirected: { value: redirected || response.redirected },
    type: { value: response.type },
    url: { value: response.url },
    clone: { value: () => annotate(Response.prototype.clone.call(result)) },
  });
  return annotate(safe);
}

/**
 * Wrap a server-side fetch function and bind the credential to an HTTPS or loopback HTTP origin.
 * The wrapped fetch must honor manual redirects and expose redirect locations.
 */
export function applyCredential(
  token: PlacementToken, client: Fetch, origin: URL | string, options: ApplyCredentialOptions = {},
): Fetch {
  const placement = placeCredential(token, options);
  const type = tokenType(token) ?? "Credential placement";
  const bound = originUrl(origin);
  if (!bound) throw new CredentialPlacementError("invalid_origin", type + ": origin must be HTTPS or loopback HTTP");
  const allowRedirect = options.allowRedirect ?? defaultAllowRedirect;
  return async (input, init) => {
    const request = new Request(input, init);
    let url = new URL(request.url);
    const headers = new Headers(request.headers);
    let method = request.method;
    let body = request.body;
    for (let hop = 0; ; hop++) {
      const onOrigin = defaultAllowRedirect(bound, url);
      const sent = new URL(url);
      const sentHeaders = new Headers(headers);
      if (onOrigin) setFields(sent, sentHeaders, placement, true);
      let response: Response;
      let replay: Request | undefined;
      try {
        const wire = hop === 0 && !onOrigin
          ? new Request(request, { redirect: "manual" })
          : outbound(request, sent, sentHeaders, method, body);
        if (body && request.redirect === "follow") replay = wire.clone();
        response = await client(wire);
      } catch {
        void replay?.body?.cancel().catch(() => {});
        throw new TypeError("Credential placement: HTTP request failed");
      }
      if (response.type === "opaqueredirect") {
        void replay?.body?.cancel().catch(() => {});
        throw new CredentialPlacementError("redirect_refused", type + ": redirect from " + sent.hostname + " is opaque");
      }
      const location = response.headers.get("location");
      if (!location || !redirectStatuses.has(response.status) || request.redirect === "manual") {
        void replay?.body?.cancel().catch(() => {});
        return onOrigin || hop > 0 ? safeResponse(response, hop > 0) : response;
      }
      void response.body?.cancel().catch(() => {});
      let target: URL | undefined;
      try {
        target = new URL(location, sent);
        if (request.redirect !== "error" && hop < 20
            && allowRedirect(new URL(sent), new URL(target))
            && ["https:", "http:"].includes(target.protocol) && !target.username && !target.password) {
          if (!defaultAllowRedirect(url, target)) {
            headers.delete("authorization");
            headers.delete("cookie");
            if (!defaultAllowRedirect(bound, target)) setFields(target, headers, placement, false);
          }
          if ((response.status === 303 && method !== "GET" && method !== "HEAD")
              || ((response.status === 301 || response.status === 302) && method === "POST")) {
            method = "GET";
            body = null;
            void replay?.body?.cancel().catch(() => {});
            for (const name of ["content-encoding", "content-language", "content-location", "content-type", "content-length"]) {
              headers.delete(name);
            }
          } else {
            body = replay?.body ?? null;
          }
          url = target;
          continue;
        }
      } catch {
        // Location and policy exceptions can contain credentials.
      }
      void replay?.body?.cancel().catch(() => {});
      throw new CredentialPlacementError("redirect_refused", type + ": redirect to " + (target?.hostname ?? "invalid host") + " refused");
    }
  };
}
