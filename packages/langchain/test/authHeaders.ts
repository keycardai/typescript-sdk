// Test-only helpers: outside src/, so they are not built or published.
// Build Authorization header values when the test runs, so no encoded
// credentials or tokens sit in test source. Secret scanning flags
// `Basic <base64>` and token-shaped `Bearer <jwt>` literals even when fake.

/**
 * base64(`${id}:${secret}`) over the UTF-8 bytes (RFC 7617 section 2).
 * Pass id and secret exactly as they go on the wire: for RFC 6749 section
 * 2.3.1 cases, pass the already percent-encoded parts.
 */
export function basicCredentials(id: string, secret: string): string {
  return Buffer.from(`${id}:${secret}`, "utf8").toString("base64");
}

/** The Authorization header value `Basic base64(id:secret)`. */
export function basicAuth(id: string, secret: string): string {
  return `Basic ${basicCredentials(id, secret)}`;
}

const base64url = (value: object) => Buffer.from(JSON.stringify(value), "utf8").toString("base64url");

/**
 * The Authorization header value `Bearer <header>.<payload>.<signature>` for a
 * JWT-shaped token, unsigned unless a signature is given.
 */
export function bearerJwt(header: object, payload: object = {}, signature = "AA"): string {
  return `Bearer ${base64url(header)}.${base64url(payload)}.${signature}`;
}
