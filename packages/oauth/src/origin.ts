// Credential Placement's origin and loopback rules, for every client in this
// package that decides whether a request may carry a credential.

/**
 * The origin of `href`: its scheme, host and port, with scheme and host
 * lowercased and a default port dropped, as `URL.origin` gives them.
 * `undefined` when `href` is not an absolute URL; `"null"` for a scheme with
 * no origin, such as `urn:`.
 */
export function urlOrigin(href: string): string | undefined {
  try {
    return new URL(href).origin;
  } catch {
    return undefined;
  }
}

/**
 * Whether `hostname` is loopback: `localhost`, an address in `127.0.0.0/8`,
 * or `[::1]`. It must be a `URL`'s `hostname`, which is already lowercased,
 * with IPv4 in dotted decimal and IPv6 compressed and bracketed, so these
 * forms are exhaustive.
 */
export function isLoopbackHostname(hostname: string): boolean {
  return hostname === "localhost" || hostname === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(hostname);
}
