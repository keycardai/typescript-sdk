// Test-only helper: outside src/, so it is not built or published.
// Builds HTTP Basic values when the test runs, so no encoded credentials sit in
// test source (secret scanning flags `Basic <base64>` literals even when fake).
// Pass id and secret exactly as they go on the wire: for RFC 6749 section 2.3.1
// cases, pass the already percent-encoded parts. Encodes UTF-8 (RFC 7617 section 2).

/** base64(`${id}:${secret}`) over the UTF-8 bytes. */
export function basicCredentials(id: string, secret: string): string {
  return Buffer.from(`${id}:${secret}`, "utf8").toString("base64");
}

/** The Authorization header value `Basic base64(id:secret)`. */
export function basicAuth(id: string, secret: string): string {
  return `Basic ${basicCredentials(id, secret)}`;
}
