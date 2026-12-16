// The AccessContext HTTP client: a fetch that sends each granted token to the
// resource it was granted for, by the Credential Placement rules.

import {
  defaultAllowHeader,
  defaultAllowRedirect,
  placementTokenType,
  tokenPresentation,
  type TokenPresentation,
  type TokenPresentationOptions,
} from "../credentialPlacement.js";
import { CredentialPlacementError, ResourceAccessError } from "../errors.js";
import { isLoopbackHostname, urlOrigin } from "../origin.js";
import type { AccessContext } from "./accessContext.js";

export interface AccessContextFetchOptions extends TokenPresentationOptions {
  /**
   * Decides whether the client may follow a redirect from `fromUrl`, the URL
   * that answered with the redirect, to `toUrl`. Neither URL has a placed
   * query parameter. The client calls it before each hop of a request that
   * has the credential. Default: {@link defaultAllowRedirect}.
   */
  allowRedirect?: (fromUrl: URL, toUrl: URL) => boolean;
  /**
   * The `fetch` each request goes out through, after the credential is
   * placed. It must return a 3xx response as is when called with
   * `redirect: "manual"`, as Node's global `fetch` does. Default: the global
   * `fetch`.
   */
  fetch?: typeof fetch;
}

/** The redirect limit for one request. The 11th redirect fails with `too_many_redirects`. */
const MAX_REDIRECTS = 10;

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/** Headers that describe a request body, removed when a redirect drops the body (Fetch standard, request-body-header name). */
const BODY_HEADERS = ["content-type", "content-length", "content-encoding", "content-language", "content-location"];

/**
 * Returns a `fetch` that sends each token granted in `ctx` to the resource it
 * was granted for. See `AccessContext.httpClient`.
 */
export function accessContextFetch(ctx: AccessContext, options?: AccessContextFetchOptions): typeof fetch {
  const presentationOptions: TokenPresentationOptions = { allowHeader: options?.allowHeader ?? defaultAllowHeader };
  const allowRedirect = options?.allowRedirect ?? defaultAllowRedirect;
  const base = options?.fetch;

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const send = base ?? globalThis.fetch;
    throwGlobalError(ctx);

    const raw = typeof input === "string" ? input : undefined;
    const url = new URL(input instanceof Request ? input.url : String(input));
    checkPath(raw, url);
    const resource = matchResource(ctx, url);
    const unmatchedRequest = resource === undefined && input instanceof Request ? input : undefined;
    const request = unmatchedRequest ?? new Request(input, init);
    const sendInit = unmatchedRequest ? {
      ...("cf" in unmatchedRequest ? { cf: unmatchedRequest.cf } : {}),
      cache: request.cache,
      credentials: request.credentials,
      integrity: request.integrity,
      keepalive: request.keepalive,
      mode: request.mode,
      referrer: request.referrer,
      referrerPolicy: request.referrerPolicy,
      ...init,
    } : init;
    const mode = init?.redirect ?? request.redirect;
    const integrity = resource === undefined ? init?.integrity ?? request.integrity : "";
    const integrityOverride = integrity ? { integrity: "" } : undefined;
    const signal = unmatchedRequest && init?.signal !== undefined ? init.signal : request.signal;
    let method = unmatchedRequest && init?.method !== undefined
      ? new Request(url, { method: init.method }).method
      : request.method;
    let headers = new Headers(resource === undefined ? init?.headers ?? unmatchedRequest?.headers : request.headers);
    if (resource !== undefined) headers.delete("authorization");
    const byteBody = resource === undefined ? snapshotByteBody(init?.body) : undefined;
    let body = resource === undefined
      ? byteBody ?? init?.body ?? unmatchedRequest?.body ?? null
      : await readBody(request, request.signal);
    let current = url;
    let credentialResource = resource;
    let placed: TokenPresentation | undefined;
    let tokenType = "";

    for (let redirects = 0; ; redirects++) {
      let sent: { url: URL; headers: Headers };
      if (credentialResource !== undefined) {
        const token = ctx.access(credentialResource);
        tokenType = typeof token.tokenType === "string" ? placementTokenType(token.tokenType) : "";
        checkOrigin(credentialResource, tokenType);
        placed = tokenPresentation(token, presentationOptions);
        sent = applyPresentation(placed, current, headers);
      } else {
        sent = placed ? removePresentation(placed, current, headers) : { url: current, headers };
      }

      let response: Response;
      try {
        if (resource === undefined && redirects === 0) {
          response = await send(input, { ...init, ...(byteBody ? { body: byteBody } : {}), ...integrityOverride, redirect: "manual" });
        } else {
          // The caller's other init fields, such as `dispatcher` or `cf`, go to every hop.
          response = await send(sent.url.href, { ...sendInit, ...integrityOverride, method, headers: sent.headers, body, redirect: "manual", signal });
        }
      } catch (error) {
        throw credentialResource !== undefined ? sendError(request.signal, sent.url) : error;
      }

      const location = firstLocation(response.headers);
      const scrubbedLocation = placed && location !== null ? withoutQueryRef(placed, location) : location;
      if (scrubbedLocation === null || !REDIRECT_STATUSES.has(response.status) || mode === "manual") {
        if (placed) return withURL(response, withoutQuery(placed, sent.url), redirects > 0, scrubbedLocation);
        if (integrity) {
          await verifyIntegrity(response, integrity);
          signal?.throwIfAborted();
        }
        return redirects === 0 ? response : setURL(response, sent.url.href, true);
      }
      const responseBody = response.body as ReadableStream | { destroy(): void } | null;
      if (responseBody && "cancel" in responseBody) await responseBody.cancel();
      else responseBody?.destroy();
      if (mode === "error") {
        throw new TypeError("fetch failed: redirect mode is error");
      }
      if (redirects === MAX_REDIRECTS) {
        throw new CredentialPlacementError("too_many_redirects", `more than ${MAX_REDIRECTS} redirects`, tokenType);
      }

      const next = new URL(scrubbedLocation, current);
      checkPath(scrubbedLocation, next);
      const crossOrigin = urlOrigin(current.href) !== urlOrigin(next.href);
      if (credentialResource !== undefined && !allowRedirect(new URL(current), new URL(next))) {
        throw new CredentialPlacementError("redirect_refused", `redirect to host "${next.host}" refused`, tokenType);
      }
      if (crossOrigin && (init?.mode ?? request.mode) === "same-origin") {
        throw new TypeError("fetch failed: request mode is same-origin");
      }

      // The Fetch standard's method and header changes for a redirect.
      headers = new Headers(headers);
      headers.delete("authorization");
      if (((response.status === 301 || response.status === 302) && method === "POST") ||
          (response.status === 303 && method !== "GET" && method !== "HEAD")) {
        method = "GET";
        body = null;
        for (const name of BODY_HEADERS) headers.delete(name);
      }
      if (resource === undefined && body && typeof body === "object" && Symbol.asyncIterator in body) {
        throw new TypeError("fetch failed: cannot replay a streaming request body");
      }
      if (crossOrigin) {
        headers.delete("host");
        headers.delete("proxy-authorization");
        headers.delete("cookie");
      }

      // A hop gets the credential only while every hop so far stays under the original resource.
      if (credentialResource !== undefined && matchResource(ctx, next) !== credentialResource) {
        credentialResource = undefined;
      }
      current = next;
    }
  };
}

function snapshotByteBody(body: BodyInit | null | undefined): ArrayBuffer | undefined {
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength).slice().buffer;
  }
  if (body instanceof ArrayBuffer) return body.slice(0);
  return undefined;
}

function throwGlobalError(ctx: AccessContext): void {
  if (ctx.hasError()) {
    throw new ResourceAccessError(undefined, { errorType: "global_error", errorDetails: ctx.getError() });
  }
}

/**
 * Refuses a URL whose path has a `.` or `..` segment after one
 * percent-decoding. `raw` is the URL or reference as given, when there is
 * one. The WHATWG URL parser removes dot segments, so only the raw form
 * shows them.
 */
function checkPath(raw: string | undefined, url: URL): void {
  const rawPath = raw === undefined ? undefined : referencePath(raw);
  if ((rawPath !== undefined && hasDotSegment(rawPath)) || hasDotSegment(url.pathname)) {
    throw new CredentialPlacementError("invalid_path", `the path to host "${url.host}" has a . or .. segment`);
  }
}

/**
 * The path of a URL or a reference that starts with a scheme or `/`.
 * `undefined` for a relative-path reference, where dot segments say how to
 * resolve it.
 *
 * Reads `ref` the way the WHATWG URL parser reads an http(s) URL. Leading and
 * trailing C0 controls and spaces are dropped, tab, CR and LF are removed,
 * and `\` is a path separator.
 */
function referencePath(ref: string): string | undefined {
  let rest = ref.replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, "").replace(/[\t\n\r]/g, "").replace(/\\/g, "/");
  const scheme = /^[A-Za-z][A-Za-z0-9+.-]*:/.exec(rest);
  if (scheme) rest = rest.slice(scheme[0].length);
  if (rest.startsWith("//")) {
    const end = rest.slice(2).search(/[/?#]/);
    rest = end < 0 ? "" : rest.slice(2 + end);
  } else if (!scheme && !rest.startsWith("/")) {
    return undefined;
  }
  const end = rest.search(/[?#]/);
  return end < 0 ? rest : rest.slice(0, end);
}

/**
 * Reports whether `path` has a `.` or `..` segment after one percent-decoding.
 * Only `%2E` and `%2F` can make such a segment, so only they are decoded.
 */
export function hasDotSegment(path: string): boolean {
  const decoded = path.replace(/%2e/gi, ".").replace(/%2f/gi, "/");
  return decoded.split("/").some((segment) => segment === "." || segment === "..");
}

/**
 * Normalizes percent-encoding in a path (RFC 3986 sections 6.2.2.1 and
 * 6.2.2.2): hex digits are uppercased, and escapes of unreserved characters
 * are decoded. Other escapes, such as `%2F`, stay encoded.
 */
export function normalizePath(path: string): string {
  return path.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) => {
    const c = String.fromCharCode(parseInt(hex, 16));
    return /[A-Za-z0-9\-._~]/.test(c) ? c : `%${hex.toUpperCase()}`;
  });
}

/**
 * Returns the resource in `ctx`, with a token or a recorded error, whose path
 * is the longest that `url` falls under, or `undefined` when there is none.
 *
 * @throws {CredentialPlacementError} `ambiguous_resource` when two resources have that path.
 */
function matchResource(ctx: AccessContext, url: URL): string | undefined {
  const path = normalizePath(url.pathname);
  let best: string | undefined;
  let bestLength = -1;
  let tie = false;
  for (const resource of new Set([...ctx.getSuccessfulResources(), ...ctx.getFailedResources()])) {
    let resourceURL: URL;
    try {
      resourceURL = new URL(resource);
    } catch {
      continue;
    }
    if (resourceURL.protocol !== "https:" && resourceURL.protocol !== "http:") continue;
    if (resourceURL.origin !== url.origin) continue;
    let resourcePath = normalizePath(resourceURL.pathname);
    if (resourcePath.endsWith("/")) resourcePath = resourcePath.slice(0, -1);
    if (resourcePath !== "" && path !== resourcePath && !path.startsWith(`${resourcePath}/`)) continue;
    if (resourcePath.length > bestLength) {
      best = resource;
      bestLength = resourcePath.length;
      tie = false;
    } else if (resourcePath.length === bestLength) {
      tie = true;
    }
  }
  if (tie) {
    throw new CredentialPlacementError(
      "ambiguous_resource",
      `more than one resource has the longest path match for a request to host "${url.host}"`,
    );
  }
  return best;
}

function checkOrigin(resource: string, tokenType: string): void {
  const url = new URL(resource);
  if (url.protocol === "http:" && !isLoopbackHostname(url.hostname)) {
    throw new CredentialPlacementError("invalid_origin", `resource ${url.origin} is http and not loopback`, tokenType);
  }
}

/**
 * Returns the URL and headers to send with `p` applied: a header field
 * replaces every header of that name; a query field replaces every parameter
 * of that form-decoded name and goes at the end; a cookie field replaces every
 * cookie of that name and goes at the end of one `Cookie` header.
 */
function applyPresentation(p: TokenPresentation, url: URL, headers: Headers): { url: URL; headers: Headers } {
  const h = new Headers(headers);
  for (const [name, value] of Object.entries(p.headers)) h.set(name, value);

  const u = new URL(url);
  let query = u.search.slice(1);
  for (const [name, value] of Object.entries(p.query)) {
    const param = new URLSearchParams([[name, value]]).toString();
    query = dropQueryParam(query, name);
    query = query ? `${query}&${param}` : param;
  }
  u.search = query;

  for (const [name, value] of Object.entries(p.cookies)) {
    h.set("cookie", [...dropCookie(h.get("cookie"), name), `${name}=${value}`].join("; "));
  }
  return { url: u, headers: h };
}

/** Returns the URL and headers to send with every header, query parameter and cookie named in `p` removed. */
function removePresentation(p: TokenPresentation, url: URL, headers: Headers): { url: URL; headers: Headers } {
  const h = new Headers(headers);
  for (const name of Object.keys(p.headers)) h.delete(name);
  for (const name of Object.keys(p.cookies)) {
    const kept = dropCookie(h.get("cookie"), name);
    if (kept.length > 0) h.set("cookie", kept.join("; "));
    else h.delete("cookie");
  }
  return { url: withoutQuery(p, url), headers: h };
}

/** Returns `url` without the query parameters named in `p`. */
function withoutQuery(p: TokenPresentation, url: URL): URL {
  return new URL(withoutQueryRef(p, url.href));
}

/** Removes the query parameters named in `p` from a URL reference. The rest keeps its bytes. */
function withoutQueryRef(p: TokenPresentation, ref: string): string {
  const hash = ref.indexOf("#");
  const beforeHash = hash < 0 ? ref : ref.slice(0, hash);
  const fragment = hash < 0 ? "" : ref.slice(hash);
  const question = beforeHash.indexOf("?");
  if (question < 0) return ref;
  let query = beforeHash.slice(question + 1);
  for (const name of Object.keys(p.query)) query = dropQueryParam(query, name);
  return beforeHash.slice(0, question) + (query ? `?${query}` : "") + fragment;
}

/** Removes every parameter of `query` whose form-decoded name is `name`. The others keep their order and bytes. */
function dropQueryParam(query: string, name: string): string {
  if (query === "") return "";
  return query
    .split("&")
    .filter((param) => formDecode(param.split("=", 1)[0]) !== name)
    .join("&");
}

function formDecode(s: string): string | undefined {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return undefined;
  }
}

/** Splits a `Cookie` header value into cookies and removes every cookie named `name`, compared with case. */
function dropCookie(header: string | null, name: string): string[] {
  if (!header) return [];
  return header
    .split(";")
    .map((cookie) => cookie.trim())
    .filter((cookie) => cookie !== "" && cookie.split("=", 1)[0].trim() !== name);
}

/**
 * Reads the body of `request` into memory. When `signal` aborts, the read is
 * canceled and the promise rejects with `signal.reason`.
 */
async function readBody(request: Request, signal: AbortSignal): Promise<ArrayBuffer | null> {
  signal.throwIfAborted();
  if (!request.body) return null;
  const reader = request.body.getReader();
  const cancel = () => void reader.cancel(signal.reason).catch(() => {});
  signal.addEventListener("abort", cancel, { once: true });
  try {
    const chunks: Uint8Array[] = [];
    let length = 0;
    for (;;) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      chunks.push(value);
      length += value.byteLength;
    }
    const body = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return body.buffer;
  } finally {
    signal.removeEventListener("abort", cancel);
  }
}

/**
 * The first value of the `Location` header, or null when there is none.
 * `Headers.get` joins several values with ", ", and a URL does not hold a
 * space.
 */
function firstLocation(headers: Headers): string | null {
  const value = headers.get("location");
  return value === null ? null : value.split(", ", 1)[0];
}

/** Verifies the final response using the strongest supported SRI algorithm in the metadata. */
async function verifyIntegrity(response: Response, metadata: string): Promise<void> {
  let strength = 0;
  let hashes: string[] = [];
  for (const entry of metadata.split(/[\t\n\f\r ]+/)) {
    const match = /^sha(256|384|512)-([^?]*)/i.exec(entry);
    if (!match) continue;
    const bits = Number(match[1]);
    if (bits < strength) continue;
    if (bits > strength) {
      strength = bits;
      hashes = [];
    }
    hashes.push(match[2].replace(/-/g, "+").replace(/_/g, "/").replace(/={1,2}$/, ""));
  }
  if (!strength) return;
  if (response.type === "opaque" || response.type === "opaqueredirect" || response.type === "error") {
    throw new TypeError("fetch failed: response cannot be checked for integrity");
  }
  const bytes = await response.clone().arrayBuffer();
  const subtle = globalThis.crypto?.subtle ?? (await import("node:crypto")).webcrypto.subtle;
  const digest = new Uint8Array(await subtle.digest(`SHA-${strength}`, bytes));
  const actual = btoa(String.fromCharCode(...digest)).replace(/=+$/, "");
  if (!hashes.includes(actual)) {
    throw new TypeError("fetch failed: integrity mismatch");
  }
}

/**
 * Returns a copy of `response` whose `url` is `url`, which has no placed query
 * parameter. The copy is a new `Response`, so the URL it holds internally,
 * which `clone()` reads, is never the sent URL. Its `clone()` keeps `url` and
 * `redirected`. A non-null `location` replaces the `Location` header.
 */
function withURL(response: Response, url: URL, redirected: boolean, location: string | null): Response {
  let headers = response.headers;
  if (location !== null) {
    headers = new Headers(headers);
    headers.set("location", location);
  }
  const copy = new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  return setURL(copy, url.href, redirected);
}

function setURL(response: Response, href: string, redirected: boolean): Response {
  const clone = response.clone.bind(response);
  return Object.defineProperties(response, {
    url: { value: href, configurable: true },
    redirected: { value: redirected, configurable: true },
    clone: { value: () => setURL(clone(), href, redirected), configurable: true },
  });
}

/**
 * The error to throw when the base `fetch` fails on a hop with the
 * credential. That `fetch` saw the credential in the URL and headers, so its
 * error is never thrown or kept as a cause. When `signal` has aborted, the
 * error is `signal.reason`, which comes from the caller.
 */
function sendError(signal: AbortSignal, url: URL): unknown {
  if (signal.aborted) return signal.reason;
  return new TypeError(`fetch failed: request to host "${url.host}" failed`);
}
