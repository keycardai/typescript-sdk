// Credential Placement: where a token response's credential goes on a request
// to the resource it was granted for.

import { CredentialPlacementError, type CredentialPlacementReason } from "./errors.js";
import { setPrinted } from "./printed.js";
import type { TokenResponse } from "./tokenExchange.js";
import { urlOrigin } from "./origin.js";

/** The token types `tokenPresentation` accepts. `token_type` is compared without regard to ASCII case. */
export const PlacementTokenType = {
  BEARER: "Bearer",
  BASIC: "Basic",
  KEYCARD_API_KEY: "Keycard-API-Key",
  KEYCARD_PASSWORD: "Keycard-Password",
} as const;
export type PlacementTokenType = (typeof PlacementTokenType)[keyof typeof PlacementTokenType];

/**
 * Where a token's credential goes on a request to the resource. Each map is
 * name to value and may be empty. A name appears at most once in a map.
 *
 * `headers` names compare without regard to case. A `scheme` method becomes
 * the `Authorization` header. `query` and `cookies` names keep the case the
 * token response gave.
 *
 * The values are secrets. `util.inspect` and `console.log` print the names in
 * each map and leave out the values.
 */
export interface TokenPresentation {
  readonly headers: Readonly<Record<string, string>>;
  readonly query: Readonly<Record<string, string>>;
  readonly cookies: Readonly<Record<string, string>>;
}

export interface TokenPresentationOptions {
  /**
   * Decides whether a `method` may put a value in the header `name`.
   * Placement calls it only for names that are RFC 9110 tokens, and refuses
   * any other name whatever it returns. Default: {@link defaultAllowHeader}.
   * Call `defaultAllowHeader` from it to refuse more names and still refuse
   * the default ones.
   */
  allowHeader?: (name: string) => boolean;
}

// Header names, in lower case, that defaultAllowHeader refuses. They control
// the connection, message framing, content decoding, routing or a proxy.
// Cookie is on the list because the cookie value checks run only for
// `in: cookie`.
const REFUSED_HEADERS: ReadonlySet<string> = new Set([
  "connection",
  "proxy-connection",
  "keep-alive",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "proxy-authenticate",
  "proxy-authorization",
  "content-length",
  "content-type",
  "content-encoding",
  "expect",
  "host",
  "forwarded",
  "cookie",
]);

/**
 * Returns false for `Connection`, `Proxy-Connection`, `Keep-Alive`, `TE`,
 * `Trailer`, `Transfer-Encoding`, `Upgrade`, `Proxy-Authenticate`,
 * `Proxy-Authorization`, `Content-Length`, `Content-Type`,
 * `Content-Encoding`, `Expect`, `Host`, `Forwarded` and `Cookie`, and for any
 * name that starts with `X-Forwarded-` or `Sec-`, ignoring ASCII case. Returns
 * true for every other name, `Authorization` included.
 */
export function defaultAllowHeader(name: string): boolean {
  const lower = asciiLower(name);
  return !REFUSED_HEADERS.has(lower) && !lower.startsWith("x-forwarded-") && !lower.startsWith("sec-");
}

/**
 * Returns true when `fromUrl` and `toUrl` have the same scheme, host and
 * port. A port equal to the scheme's default matches an absent port. Returns
 * false when either is not an absolute URL.
 */
export function defaultAllowRedirect(fromUrl: string | URL, toUrl: string | URL): boolean {
  const from = urlOrigin(String(fromUrl));
  return from !== undefined && from !== "null" && from === urlOrigin(String(toUrl));
}

/**
 * Returns where `token`'s credential goes on a request to the resource, per
 * its `tokenType` and `method`. It does not make a request.
 *
 * - `Bearer`, or an empty `tokenType`: `Authorization: Bearer <accessToken>`.
 * - `Basic`: `Authorization: Basic base64(<userId>:<accessToken>)`.
 * - `Keycard-API-Key`: one field, where `method` says.
 * - `Keycard-Password`: `username` where `method.username` says, and
 *   `accessToken` where `method.password` says.
 *
 * `AccessContext.fetch` sends granted tokens and checks redirects. If you
 * send these fields yourself, check every redirect hop with
 * {@link defaultAllowRedirect} or a stricter function, and do not send the
 * credential to a hop that fails.
 *
 * @throws {CredentialPlacementError} when it refuses the token.
 */
export function tokenPresentation(token: TokenResponse, options?: TokenPresentationOptions): TokenPresentation {
  if (!token || typeof token !== "object") {
    throw new CredentialPlacementError("invalid_credential", "token response is missing");
  }
  const placer = new Placer(token, options?.allowHeader ?? defaultAllowHeader);
  switch (placer.tokenType) {
    case PlacementTokenType.BEARER:
      placer.bearer();
      break;
    case PlacementTokenType.BASIC:
      placer.basic();
      break;
    case PlacementTokenType.KEYCARD_API_KEY:
      placer.apiKey();
      break;
    case PlacementTokenType.KEYCARD_PASSWORD:
      placer.password();
      break;
    default:
      throw placer.refuse(
        "unsupported_token_type",
        "token_type is not Bearer, Basic, Keycard-API-Key or Keycard-Password",
      );
  }
  return placer.result();
}

/**
 * Returns the spelling of a known token type in {@link PlacementTokenType},
 * `Bearer` for an absent or empty one, and `tokenType` itself otherwise.
 */
export function placementTokenType(tokenType: string | undefined): string {
  if (!tokenType) return PlacementTokenType.BEARER;
  const lower = asciiLower(tokenType);
  for (const known of Object.values(PlacementTokenType)) {
    if (asciiLower(known) === lower) return known;
  }
  return tokenType;
}

/**
 * Throws `unsupported_token_type` unless `token` is a `Bearer` token. For an
 * integration that hands the bare token to a host that sends it as
 * `Authorization: Bearer`.
 *
 * @throws {CredentialPlacementError}
 */
export function requireBearerToken(token: TokenResponse): void {
  const tokenType = tokenTypeOf(token);
  if (tokenType !== PlacementTokenType.BEARER) {
    throw new CredentialPlacementError(
      "unsupported_token_type",
      "the integration sends the token as Authorization: Bearer",
      tokenType,
    );
  }
}

/**
 * Returns `token.tokenType` as {@link placementTokenType} spells it.
 *
 * @throws {CredentialPlacementError} `unsupported_token_type` when `tokenType` is present and not a string.
 */
function tokenTypeOf(token: TokenResponse | undefined): string {
  const tokenType: unknown = token?.tokenType;
  if (tokenType === undefined || tokenType === null) return PlacementTokenType.BEARER;
  if (typeof tokenType !== "string") {
    throw new CredentialPlacementError("unsupported_token_type", "token_type is not a string");
  }
  return placementTokenType(tokenType);
}

type In = "header" | "query" | "cookie";

interface Entry {
  in: string;
  name: string;
}

/** Checks one token response and builds its presentation. */
class Placer {
  readonly tokenType: string;
  readonly #token: TokenResponse;
  readonly #allowHeader: (name: string) => boolean;
  // Object.fromEntries turns these lists into maps, so a name such as
  // __proto__ becomes an own property.
  readonly #fields: Record<In, [string, string][]> = { header: [], query: [], cookie: [] };

  constructor(token: TokenResponse, allowHeader: (name: string) => boolean) {
    this.#token = token;
    this.#allowHeader = allowHeader;
    this.tokenType = tokenTypeOf(token);
  }

  refuse(reason: CredentialPlacementReason, message: string): CredentialPlacementError {
    return new CredentialPlacementError(reason, message, this.tokenType);
  }

  result(): TokenPresentation {
    const presentation: TokenPresentation = {
      headers: Object.fromEntries(this.#fields.header),
      query: Object.fromEntries(this.#fields.query),
      cookies: Object.fromEntries(this.#fields.cookie),
    };
    return setPrinted(presentation, "TokenPresentation", (p) => ({
      headers: Object.keys(p.headers),
      query: Object.keys(p.query),
      cookies: Object.keys(p.cookies),
    }));
  }

  bearer(): void {
    const accessToken = this.#secret("accessToken", "access_token");
    this.#headerValue("access_token", accessToken);
    this.#fields.header.push(["Authorization", `Bearer ${accessToken}`]);
  }

  basic(): void {
    const userId = this.#secret("userId", "user_id");
    if (userId === "") throw this.refuse("invalid_credential", "user_id is missing");
    if (userId.includes(":")) throw this.refuse("invalid_credential", "user_id has a colon (RFC 7617 section 2)");
    const accessToken = this.#secret("accessToken", "access_token");
    if (accessToken === "") throw this.refuse("invalid_credential", "access_token is empty");
    // RFC 7617 section 2: standard base64 with padding over the UTF-8 bytes.
    const bytes = new TextEncoder().encode(`${userId}:${accessToken}`);
    const encoded = btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
    this.#fields.header.push(["Authorization", `Basic ${encoded}`]);
  }

  apiKey(): void {
    const members = this.#object(this.#token.method, "method", ["in", "name", "scheme_parameter"]);
    const entry = this.#inAndName(members, "method");
    const schemeParameter = this.#optionalString(members, "method", "scheme_parameter");
    if (schemeParameter !== undefined && entry.in !== "scheme") {
      throw this.refuse("invalid_method", `method.scheme_parameter is set and method.in is "${entry.in}", not scheme`);
    }

    const key = this.#secret("accessToken", "access_token");
    switch (entry.in) {
      case "header":
        this.#headerName("method", entry.name);
        this.#headerValue("access_token", key);
        this.#fields.header.push([entry.name, key]);
        return;
      case "query":
        if (entry.name === "") throw this.refuse("invalid_method", "method.name is empty");
        if (key === "") throw this.refuse("invalid_credential", "access_token is empty");
        this.#fields.query.push([entry.name, key]);
        return;
      case "cookie":
        if (!isToken(entry.name)) {
          throw this.refuse("invalid_method", `cookie name "${entry.name}" in method.name is not an RFC 9110 token`);
        }
        this.#cookieValue("access_token", key);
        this.#fields.cookie.push([entry.name, key]);
        return;
      case "scheme":
        if (!isToken(entry.name)) {
          throw this.refuse("invalid_method", `scheme name "${entry.name}" in method.name is not an RFC 9110 token`);
        }
        if (schemeParameter !== undefined && !isToken(schemeParameter)) {
          throw this.refuse("invalid_method", `method.scheme_parameter "${schemeParameter}" is not an RFC 9110 token`);
        }
        this.#headerValue("access_token", key);
        this.#fields.header.push([
          "Authorization",
          schemeParameter === undefined ? `${entry.name} ${key}` : `${entry.name} ${schemeParameter}=${key}`,
        ]);
        return;
      default:
        throw this.refuse("invalid_method", `method.in "${entry.in}" is not header, query, cookie or scheme`);
    }
  }

  password(): void {
    const members = this.#object(this.#token.method, "method", ["username", "password"]);
    if (!hasOwn(members, "username") || !hasOwn(members, "password")) {
      throw this.refuse("invalid_method", "method does not have both username and password");
    }
    const user = this.#passwordEntry(members.username, "method.username");
    const pass = this.#passwordEntry(members.password, "method.password");
    if (user.in === pass.in && asciiLower(user.name) === asciiLower(pass.name)) {
      throw this.refuse("invalid_method", `method.username and method.password both name ${user.in} "${user.name}"`);
    }

    const username = this.#secret("username", "username");
    if (username === "") throw this.refuse("invalid_credential", "username is missing");
    this.#entryValue("username", user, username);
    const password = this.#secret("accessToken", "access_token");
    this.#entryValue("access_token", pass, password);
    this.#fields[user.in as In].push([user.name, username]);
    this.#fields[pass.in as In].push([pass.name, password]);
  }

  /** Reads a secret member of the token response. Absent is empty; any other non-string is refused. */
  #secret(field: "accessToken" | "userId" | "username", member: string): string {
    const value = this.#token[field];
    if (value === undefined || value === null) return "";
    if (typeof value !== "string") throw this.refuse("invalid_credential", `${member} is not a string`);
    return value;
  }

  #passwordEntry(raw: unknown, path: string): Entry {
    const members = this.#object(raw, path, ["in", "name"]);
    const entry = this.#inAndName(members, path);
    switch (entry.in) {
      case "header":
        this.#headerName(path, entry.name);
        return entry;
      case "query":
        if (entry.name === "") throw this.refuse("invalid_method", `${path}.name is empty`);
        return entry;
      default:
        throw this.refuse("invalid_method", `${path}.in "${entry.in}" is not header or query`);
    }
  }

  #entryValue(secret: string, entry: Entry, value: string): void {
    if (value === "") throw this.refuse("invalid_credential", `${secret} is empty`);
    if (entry.in === "header") this.#headerValue(secret, value);
  }

  /** Returns `raw` as a plain JSON object whose members are all in `allowed`. */
  #object(raw: unknown, path: string, allowed: readonly string[]): Record<string, unknown> {
    if (raw === undefined || raw === null) throw this.refuse("invalid_method", `${path} is missing`);
    if (typeof raw !== "object" || Array.isArray(raw)) throw this.refuse("invalid_method", `${path} is not an object`);
    const members = raw as Record<string, unknown>;
    for (const key of Object.keys(members)) {
      if (!allowed.includes(key)) throw this.refuse("invalid_method", `${path} has unknown member "${key}"`);
    }
    return members;
  }

  #inAndName(members: Record<string, unknown>, path: string): Entry {
    const where = this.#optionalString(members, path, "in");
    if (where === undefined) throw this.refuse("invalid_method", `${path} has no in`);
    const name = this.#optionalString(members, path, "name");
    if (name === undefined) throw this.refuse("invalid_method", `${path} has no name`);
    return { in: where, name };
  }

  #optionalString(members: Record<string, unknown>, path: string, key: string): string | undefined {
    if (!hasOwn(members, key)) return undefined;
    const value = members[key];
    if (typeof value !== "string") throw this.refuse("invalid_method", `${path}.${key} is not a string`);
    return value;
  }

  #headerName(path: string, name: string): void {
    if (!isToken(name)) {
      throw this.refuse("invalid_method", `header name "${name}" in ${path}.name is not an RFC 9110 token`);
    }
    if (!this.#allowHeader(name)) {
      throw this.refuse("invalid_method", `header name "${name}" in ${path}.name is not allowed`);
    }
  }

  /**
   * Refuses an empty value, a value with a character other than visible
   * ASCII, space or horizontal tab, and a value that starts or ends with a
   * space or tab. Receivers strip that whitespace (RFC 9110 section 5.5).
   */
  #headerValue(secret: string, value: string): void {
    if (value === "") throw this.refuse("invalid_credential", `${secret} is empty`);
    if (/^[ \t]|[ \t]$/.test(value)) {
      throw this.refuse("invalid_credential", `${secret} starts or ends with a space or tab`);
    }
    if (/[^\t\x20-\x7e]/.test(value)) {
      throw this.refuse("invalid_credential", `${secret} has a character that cannot go in a header`);
    }
  }

  /** Refuses an empty value, or one with a character that is not a cookie-octet (RFC 6265 section 4.1.1). */
  #cookieValue(secret: string, value: string): void {
    if (value === "") throw this.refuse("invalid_credential", `${secret} is empty`);
    if (/[^\x21-\x7e]|[",;\\]/.test(value)) {
      throw this.refuse("invalid_credential", `${secret} has a character that cannot go in a cookie`);
    }
  }
}

function hasOwn(object: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(object, key);
}

/** Whether `s` is an RFC 9110 token (section 5.6.2). */
function isToken(s: string): boolean {
  return /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(s);
}

/**
 * Lowercases ASCII letters only. `toLowerCase` folds U+212A KELVIN SIGN to
 * `k`, so two different names would compare equal.
 */
function asciiLower(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}
