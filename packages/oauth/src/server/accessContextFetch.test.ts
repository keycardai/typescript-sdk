import { jest } from '@jest/globals';
import { AccessContext } from './accessContext.js';
import { hasDotSegment, normalizePath, type AccessContextFetchOptions } from './accessContextFetch.js';
import { defaultAllowRedirect } from '../credentialPlacement.js';
import { CredentialPlacementError, ResourceAccessError } from '../errors.js';
import type { TokenResponse } from '../tokenExchange.js';

// The "Sending requests" rows of the AccessContext spec,
// specs/delegated-access/access-context.md in keycard-sdk-spec. Each case
// cites its row. Every request goes to a fake base fetch; nothing reaches the
// network.

const API = 'https://api.example';

interface Sent {
  url: string;
  method: string;
  headers: Headers;
  body: string | null;
}

/**
 * A fake base fetch. `answer` gives the response for each request; by default
 * every request gets 200. `sent` lists the requests in order.
 */
function fakeServer(answer: (url: URL, n: number) => Response = () => new Response('ok')) {
  const sent: Sent[] = [];
  const fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    sent.push({
      url: request.url,
      method: request.method,
      headers: request.headers,
      body: request.body ? await request.text() : null,
    });
    return answer(new URL(request.url), sent.length - 1);
  });
  return { sent, fetch: fetch as unknown as typeof globalThis.fetch, mock: fetch };
}

function redirect(location: string, status = 302): Response {
  return new Response(null, { status, headers: { location } });
}

function apiKey(method: Record<string, string>, accessToken = 'k'): TokenResponse {
  return { accessToken, tokenType: 'Keycard-API-Key', method };
}

const headerKey = (key = 'k') => apiKey({ in: 'header', name: 'X-API-Key' }, key);
const queryKey = (key = 'k') => apiKey({ in: 'query', name: 'api_key' }, key);

function client(
  tokens: Record<string, TokenResponse>,
  server: ReturnType<typeof fakeServer>,
  options?: Omit<AccessContextFetchOptions, 'fetch'>,
) {
  const ctx = new AccessContext(tokens);
  return { ctx, fetch: ctx.httpClient({ ...options, fetch: server.fetch }) };
}

async function rejection(promise: Promise<unknown>): Promise<Error> {
  try {
    await promise;
  } catch (error) {
    return error as Error;
  }
  throw new Error('expected a rejection');
}

describe('AccessContext.httpClient applying', () => {
  // Each row: the token for API, the request, and what the server receives.
  const rows: [string, TokenResponse, string, RequestInit, (s: Sent) => void][] = [
    [
      // Spec row 17.
      'a scheme placement replaces Authorization',
      apiKey({ in: 'scheme', name: 'Token' }),
      `${API}/x`,
      { headers: { Authorization: 'Bearer old' } },
      (s) => expect(s.headers.get('authorization')).toBe('Token k'),
    ],
    [
      // Spec row 18.
      'a header placement removes Authorization',
      headerKey(),
      `${API}/x`,
      { headers: { Authorization: 'Bearer old' } },
      (s) => {
        expect(s.headers.get('x-api-key')).toBe('k');
        expect(s.headers.has('authorization')).toBe(false);
      },
    ],
    [
      // Spec row 19.
      'a query placement removes Authorization',
      queryKey(),
      `${API}/x`,
      { headers: { Authorization: 'Bearer old' } },
      (s) => {
        expect(s.url).toBe(`${API}/x?api_key=k`);
        expect(s.headers.has('authorization')).toBe(false);
      },
    ],
    [
      // Spec row 20.
      'a header placement replaces a header of any case',
      headerKey(),
      `${API}/x`,
      { headers: { 'x-api-key': 'old' } },
      (s) => expect(s.headers.get('x-api-key')).toBe('k'),
    ],
    [
      // Spec row 21.
      'a query value is form-encoded at the end',
      queryKey('a b&c'),
      `${API}/mcp?x=1`,
      {},
      (s) => expect(s.url).toBe(`${API}/mcp?x=1&api_key=a+b%26c`),
    ],
    [
      // Spec row 22.
      'a query placement replaces every parameter of its name',
      queryKey(),
      `${API}/mcp?api_key=old&x=1&api_key=old2&y=%2F`,
      {},
      (s) => expect(s.url).toBe(`${API}/mcp?x=1&y=%2F&api_key=k`),
    ],
    [
      // Spec row 23.
      'query names compare form-decoded and with case',
      queryKey(),
      `${API}/mcp?api%5Fkey=old&API_KEY=1`,
      {},
      (s) => expect(s.url).toBe(`${API}/mcp?API_KEY=1&api_key=k`),
    ],
    [
      // Spec row 24.
      'a cookie placement goes at the end',
      apiKey({ in: 'cookie', name: 'X-API-KEY' }),
      `${API}/x`,
      { headers: { Cookie: 'a=1; X-API-KEY=old; b=2' } },
      (s) => expect(s.headers.get('cookie')).toBe('a=1; b=2; X-API-KEY=k'),
    ],
    [
      // Spec row 25.
      'cookie names compare with case',
      apiKey({ in: 'cookie', name: 'X-API-KEY' }),
      `${API}/x`,
      { headers: { Cookie: 'x-api-key=1' } },
      (s) => expect(s.headers.get('cookie')).toBe('x-api-key=1; X-API-KEY=k'),
    ],
    [
      // Spec row 26.
      'two Cookie headers become one',
      apiKey({ in: 'cookie', name: 'X-API-KEY' }),
      `${API}/x`,
      {
        headers: [
          ['Cookie', 'X-API-KEY=a; b=2'],
          ['Cookie', 'X-API-KEY=c'],
        ],
      },
      (s) => expect(s.headers.get('cookie')).toBe('b=2; X-API-KEY=k'),
    ],
  ];

  it.each(rows)('%s', async (_name, token, url, init, check) => {
    const server = fakeServer();
    const { fetch } = client({ [API]: token }, server);
    await fetch(url, init);
    expect(server.sent).toHaveLength(1);
    check(server.sent[0]);
  });
});

describe('AccessContext.httpClient sending', () => {
  it('refuses a token it cannot place (row 27)', async () => {
    // Spec row 27.
    const server = fakeServer();
    const { fetch } = client({ [API]: { accessToken: 'k', tokenType: 'Keycard-API-Key' } }, server);
    const error = await rejection(fetch(`${API}/x`));
    expect(error).toBeInstanceOf(CredentialPlacementError);
    expect((error as CredentialPlacementError).reason).toBe('invalid_method');
    expect(server.sent).toHaveLength(0);
  });

  it('refuses an http resource that is not loopback (row 28)', async () => {
    // Spec row 28.
    const server = fakeServer();
    const { fetch } = client({ 'http://api.example': { accessToken: 'k', tokenType: 'Bearer' } }, server);
    const error = await rejection(fetch('http://api.example/x'));
    expect((error as CredentialPlacementError).reason).toBe('invalid_origin');
    expect(server.sent).toHaveLength(0);
  });

  it('sends a request unchanged when no resource is a URL (row 29)', async () => {
    // Spec row 29.
    const server = fakeServer();
    const bearer = { accessToken: 'k', tokenType: 'Bearer' };
    const { fetch } = client({ 'api.example': bearer, 'urn:example:api': bearer }, server);
    const init = { headers: { 'X-Mine': '1' } };
    await fetch(`${API}/x`, init);
    expect(server.mock).toHaveBeenCalledWith(`${API}/x`, init);
    expect(server.sent[0].headers.has('authorization')).toBe(false);
  });

  it.each(['http://localhost:8080', 'http://127.0.0.1', 'http://[::1]:3000'])(
    'sends to the loopback http resource %s (row 30)',
    async (resource) => {
      // Spec row 30.
      const server = fakeServer();
      const { fetch } = client({ [resource]: { accessToken: 't', tokenType: 'Bearer' } }, server);
      await fetch(`${resource}/x`);
      expect(server.sent[0].headers.get('authorization')).toBe('Bearer t');
    },
  );

  it('matches a resource with the default port (row 31)', async () => {
    // Spec row 31.
    const server = fakeServer();
    const { fetch } = client({ 'https://api.example:443': { accessToken: 't', tokenType: 'Bearer' } }, server);
    await fetch(`${API}/mcp`);
    expect(server.sent[0].headers.get('authorization')).toBe('Bearer t');
  });

  it('sends a request to another origin unchanged (row 32)', async () => {
    // Spec row 32.
    const server = fakeServer();
    const { fetch } = client({ [API]: headerKey() }, server);
    await fetch('https://other.example/x', { headers: { Authorization: 'Bearer app' } });
    expect(server.sent[0].headers.get('authorization')).toBe('Bearer app');
    expect(server.sent[0].headers.has('x-api-key')).toBe(false);
  });

  // Each row: the tokens, the request path, and the X-API-Key value the server receives (null for none).
  const matching: [string, Record<string, TokenResponse>, string, string | null][] = [
    // Spec row 33.
    ['the longest path wins', { [`${API}/a`]: headerKey('ka'), [`${API}/a/b`]: headerKey('kab') }, '/a/b/c', 'kab'],
    ['a shorter path matches', { [`${API}/a`]: headerKey('ka'), [`${API}/a/b`]: headerKey('kab') }, '/a/x', 'ka'],
    ['a prefix is not a path match', { [`${API}/a`]: headerKey('ka'), [`${API}/a/b`]: headerKey('kab') }, '/ab', null],
    // Spec row 33a.
    ['a trailing slash matches the bare path', { [`${API}/mcp/`]: headerKey() }, '/mcp', 'k'],
    ['a trailing slash matches below it', { [`${API}/mcp/`]: headerKey() }, '/mcp/x', 'k'],
    ['a trailing slash is still a segment boundary', { [`${API}/mcp/`]: headerKey() }, '/mcpx', null],
    // Spec row 33b.
    ['an origin resource matches every path', { [API]: headerKey() }, '/x', 'k'],
    ['an origin resource with a slash matches every path', { [`${API}/`]: headerKey() }, '/x', 'k'],
    // Spec row 49.
    ['..b is not a dot segment', { [`${API}/a`]: headerKey() }, '/a/..b/x', 'k'],
    // Spec row 49a.
    ['%2F stays in the path', { [`${API}/api/v4`]: headerKey() }, '/api/v4/projects/group%2Fproject', 'k'],
    // Spec row 49b.
    ['escapes compare with uppercase hex', { [`${API}/api/v4/projects/team%2Fapp`]: headerKey() }, '/api/v4/projects/team%2fapp/issues', 'k'],
    ['an escape is not a segment boundary', { [`${API}/api/v4/projects/team%2Fapp`]: headerKey() }, '/api/v4/projects/team%2Fapp%2Fsub/issues', null],
    // Spec row 49c.
    ['%2F is not a segment boundary', { [`${API}/api/v4/groups/team`]: headerKey() }, '/api/v4/groups/team%2Fsub/projects', null],
    // Spec row 49d.
    ['an unreserved escape is decoded', { [`${API}/%7Euser`]: headerKey() }, '/~user/x', 'k'],
  ];

  it.each(matching)('%s', async (_name, tokens, path, expected) => {
    const server = fakeServer();
    const { fetch } = client(tokens, server);
    await fetch(`${API}${path}`);
    expect(server.sent[0].headers.get('x-api-key')).toBe(expected);
    expect(new URL(server.sent[0].url).pathname).toBe(new URL(`${API}${path}`).pathname);
  });

  it('refuses two resources with the same longest path (row 33c)', async () => {
    // Spec row 33c.
    const server = fakeServer();
    const { fetch } = client({ [`${API}/mcp`]: headerKey(), [`${API}/mcp/`]: headerKey() }, server);
    const error = await rejection(fetch(`${API}/mcp/x`));
    expect((error as CredentialPlacementError).reason).toBe('ambiguous_resource');
    expect(server.sent).toHaveLength(0);
  });

  it('throws a recorded resource error (row 34)', async () => {
    // Spec row 34.
    const server = fakeServer();
    const ctx = new AccessContext();
    ctx.setResourceError(API, { message: 'denied' });
    const error = await rejection(ctx.httpClient({ fetch: server.fetch })(`${API}/x`));
    expect(error).toBeInstanceOf(ResourceAccessError);
    expect((error as ResourceAccessError).errorType).toBe('resource_error');
    expect(server.sent).toHaveLength(0);
  });

  it.each([`${API}/x`, 'https://other.example/x'])('throws a global error for %s (row 35)', async (url) => {
    // Spec row 35.
    const server = fakeServer();
    const ctx = new AccessContext();
    ctx.setError({ message: 'zone down' });
    const error = await rejection(ctx.httpClient({ fetch: server.fetch })(url));
    expect(error).toBeInstanceOf(ResourceAccessError);
    expect((error as ResourceAccessError).errorType).toBe('global_error');
    expect(server.sent).toHaveLength(0);
  });

  it('uses a token set after the client is made (row 36)', async () => {
    // Spec row 36.
    const server = fakeServer();
    const { ctx, fetch } = client({ [API]: headerKey('old') }, server);
    ctx.setToken(API, headerKey('new'));
    await fetch(`${API}/x`);
    expect(server.sent[0].headers.get('x-api-key')).toBe('new');
  });

  it('removes a placed query parameter from a send error (row 37)', async () => {
    // Spec row 37. The fake fails the way node-fetch does, with the URL in the message.
    const key = 'query-secret';
    const fetch = jest.fn(async (input: RequestInfo | URL) => {
      throw new TypeError(`request to ${String(input)} failed`, {
        cause: new Error(`connect ECONNREFUSED for ${String(input)}`),
      });
    }) as unknown as typeof globalThis.fetch;
    const ctx = new AccessContext({ [API]: queryKey(key) });
    const error = await rejection(ctx.httpClient({ fetch })(`${API}/mcp`));
    expect(error).toBeInstanceOf(TypeError);
    expect(error.cause).toBeInstanceOf(Error);
    for (let e: unknown = error; e instanceof Error; e = (e as { cause?: unknown }).cause) {
      expect(e.message).toContain(`${API}/mcp`);
      expect(e.message).not.toContain(key);
      expect(e.message).not.toContain('api_key');
    }
  });

  it('works when read off the context and called alone (row 52)', async () => {
    // Spec row 52.
    const server = fakeServer();
    const original = globalThis.fetch;
    globalThis.fetch = server.fetch;
    try {
      const { fetch } = new AccessContext({ [API]: headerKey() });
      await fetch(`${API}/x`);
    } finally {
      globalThis.fetch = original;
    }
    expect(server.sent[0].headers.get('x-api-key')).toBe('k');
  });

  it('sends a Request input with its method, headers and body', async () => {
    const server = fakeServer();
    const { fetch } = client({ [API]: headerKey() }, server);
    await fetch(new Request(`${API}/x`, { method: 'PUT', headers: { 'X-Mine': '1' }, body: 'payload' }));
    expect(server.sent[0]).toMatchObject({ url: `${API}/x`, method: 'PUT', body: 'payload' });
    expect(server.sent[0].headers.get('x-mine')).toBe('1');
    expect(server.sent[0].headers.get('x-api-key')).toBe('k');
  });

  it('removes a placed query parameter from response.url', async () => {
    const server = fakeServer();
    const { fetch } = client({ [API]: queryKey('query-secret') }, server);
    const response = await fetch(`${API}/x?y=1`);
    expect(response.url).toBe(`${API}/x?y=1`);
  });
});

describe('AccessContext.httpClient paths', () => {
  const tokens = { [`${API}/a`]: headerKey('ka'), [`${API}/b`]: headerKey('kb') };

  it.each([
    // Spec row 48.
    '/a/%2e%2e/b/x',
    '/a/../b/x',
    '/a/%2E/x',
    '/a/./x',
    // Spec row 48a.
    '/a/%2e%2e%2fb/x',
    '/a/%2E%2E%2Fb/x',
  ])('refuses %s with invalid_path (rows 48, 48a)', async (path) => {
    const server = fakeServer();
    const { fetch } = client(tokens, server);
    const error = await rejection(fetch(`${API}${path}`));
    expect((error as CredentialPlacementError).reason).toBe('invalid_path');
    expect(server.sent).toHaveLength(0);
  });

  it('refuses a redirect hop with a dot segment (row 50)', async () => {
    // Spec row 50.
    const server = fakeServer(() => redirect('/a/%2e%2e/b'));
    const { fetch } = client(tokens, server);
    const error = await rejection(fetch(`${API}/a`));
    expect((error as CredentialPlacementError).reason).toBe('invalid_path');
    expect(server.sent).toHaveLength(1);
  });

  // RFC 3986 section 6.2.2: case normalization of escapes (6.2.2.1) and
  // decoding of unreserved characters (6.2.2.2).
  it.each([
    ['/a/b', '/a/b'],
    ['/%7euser', '/~user'],
    ['/%7Euser', '/~user'],
    ['/%41%5A%61%7A%30%39', '/AZaz09'],
    ['/%2D%2E%5F%7E', '/-._~'],
    ['/%2f', '/%2F'],
    ['/%2F', '/%2F'],
    ['/%3a%40', '/%3A%40'],
    ['/%c3%a9', '/%C3%A9'],
    ['/%zz', '/%zz'],
    ['/%2', '/%2'],
    ['', ''],
  ])('normalizePath(%j) is %j', (input, expected) => {
    expect(normalizePath(input)).toBe(expected);
  });

  // RFC 3986 section 3.3: a dot segment is a complete "." or ".." segment.
  it.each([
    ['/a/./b', true],
    ['/a/../b', true],
    ['/a/%2e/b', true],
    ['/a/%2E%2e/b', true],
    ['/a/%2e%2e%2fb', true],
    ['/..', true],
    ['.', true],
    ['/a/..b', false],
    ['/a/b..', false],
    ['/a/...', false],
    ['/a/.b/', false],
    ['/a/%2e%2e%2e', false],
    ['/', false],
  ])('hasDotSegment(%j) is %j', (input, expected) => {
    expect(hasDotSegment(input)).toBe(expected);
  });
});

describe('AccessContext.httpClient redirects', () => {
  it.each(['https://other.example/mcp', 'http://api.example/mcp', 'https://api.example:8443/mcp'])(
    'refuses a redirect to %s by default (row 38)',
    async (location) => {
      // Spec row 38.
      const server = fakeServer(() => redirect(location));
      const { fetch } = client({ [API]: headerKey() }, server);
      const error = await rejection(fetch(`${API}/mcp`));
      expect((error as CredentialPlacementError).reason).toBe('redirect_refused');
      expect(error.message).toContain(new URL(location).host);
      expect(error.message).not.toContain(location);
      expect(server.sent).toHaveLength(1);
    },
  );

  it('does not put a query credential in a redirect error (row 39)', async () => {
    // Spec row 39.
    const server = fakeServer(() => redirect('https://other.example/mcp?api_key=query-secret'));
    const { fetch } = client({ [API]: queryKey('query-secret') }, server);
    const error = await rejection(fetch(`${API}/mcp`));
    expect((error as CredentialPlacementError).reason).toBe('redirect_refused');
    expect(error.message).not.toContain('query-secret');
  });

  it('follows a redirect to the same origin with the header once (row 40)', async () => {
    // Spec row 40.
    const server = fakeServer((_url, n) => (n === 0 ? redirect('https://api.example:443/mcp') : new Response('ok')));
    const { fetch } = client({ [API]: headerKey() }, server);
    const response = await fetch(`${API}/old`);
    expect(server.sent.map((s) => s.url)).toStrictEqual([`${API}/old`, `${API}/mcp`]);
    expect(server.sent[1].headers.get('x-api-key')).toBe('k');
    expect(response.redirected).toBe(true);
  });

  it('places the query credential on the hop (row 41)', async () => {
    // Spec row 41.
    const server = fakeServer((_url, n) => (n === 0 ? redirect('/mcp') : new Response('ok')));
    const { fetch } = client({ [API]: queryKey() }, server);
    await fetch(`${API}/old`);
    expect(server.sent[1].url).toBe(`${API}/mcp?api_key=k`);
  });

  it('calls allowRedirect with each hop (row 42)', async () => {
    // Spec row 42.
    const server = fakeServer((url) =>
      url.pathname === '/a' ? redirect('/b') : redirect('https://other.example/c'),
    );
    const calls: [string, string][] = [];
    const { fetch } = client({ [API]: headerKey() }, server, {
      allowRedirect: (from, to) => {
        calls.push([from.href, to.href]);
        return defaultAllowRedirect(from, to);
      },
    });
    const error = await rejection(fetch(`${API}/a`));
    expect((error as CredentialPlacementError).reason).toBe('redirect_refused');
    expect(calls).toStrictEqual([
      [`${API}/a`, `${API}/b`],
      [`${API}/b`, 'https://other.example/c'],
    ]);
    expect(server.sent).toHaveLength(2);
  });

  it('refuses a hop allowRedirect refuses (row 43)', async () => {
    // Spec row 43.
    const server = fakeServer(() => redirect('/other'));
    const { fetch } = client({ [API]: headerKey() }, server, { allowRedirect: () => false });
    const error = await rejection(fetch(`${API}/x`));
    expect((error as CredentialPlacementError).reason).toBe('redirect_refused');
    expect(server.sent).toHaveLength(1);
  });

  it('removes every placed field on a hop to another origin (row 44)', async () => {
    // Spec row 44.
    const server = fakeServer((_url, n) => (n === 0 ? redirect('https://other.example/mcp?pw=x') : new Response('ok')));
    const token: TokenResponse = {
      accessToken: 'secret',
      tokenType: 'Keycard-Password',
      username: 'user',
      method: { username: { in: 'header', name: 'X-User' }, password: { in: 'query', name: 'pw' } },
    };
    const { fetch } = client({ [API]: token }, server, { allowRedirect: () => true });
    await fetch(`${API}/mcp`);
    expect(server.sent[0].headers.get('x-user')).toBe('user');
    expect(server.sent[1].url).toBe('https://other.example/mcp');
    expect(server.sent[1].headers.has('x-user')).toBe(false);
  });

  it('does not send one resource credential to another resource (row 45)', async () => {
    // Spec row 45.
    const server = fakeServer((_url, n) => (n === 0 ? redirect('/b/2') : new Response('ok')));
    const { fetch } = client({ [`${API}/a`]: headerKey('ka'), [`${API}/b`]: headerKey('kb') }, server);
    await fetch(`${API}/a/1`);
    expect(server.sent[1].url).toBe(`${API}/b/2`);
    expect(server.sent[1].headers.has('x-api-key')).toBe(false);
  });

  it('leaves a request without a credential to the base fetch (row 46)', async () => {
    // Spec row 46. The base fetch follows the redirect itself; the SDK adds nothing.
    const server = fakeServer();
    const { fetch } = client({ [API]: headerKey() }, server);
    await fetch('https://other.example/x');
    expect(server.mock).toHaveBeenCalledWith('https://other.example/x', undefined);
    expect(server.sent[0].headers.has('x-api-key')).toBe(false);
  });

  it('does not restore the credential after a hop without it (row 46a)', async () => {
    // Spec row 46a.
    const server = fakeServer((url) =>
      url.pathname === '/a/1' ? redirect('/public') : url.pathname === '/public' ? redirect('/a/admin') : new Response('ok'),
    );
    const { fetch } = client({ [`${API}/a`]: headerKey() }, server);
    await fetch(`${API}/a/1`);
    expect(server.sent.map((s) => [new URL(s.url).pathname, s.headers.get('x-api-key')])).toStrictEqual([
      ['/a/1', 'k'],
      ['/public', null],
      ['/a/admin', null],
    ]);
  });

  it('does not restore the credential after a hop to another origin (row 46b)', async () => {
    // Spec row 46b.
    const server = fakeServer((url) =>
      url.host === 'api.example' && url.pathname === '/a/1'
        ? redirect('https://other.example/x')
        : url.host === 'other.example'
          ? redirect(`${API}/a/2`)
          : new Response('ok'),
    );
    const { fetch } = client({ [`${API}/a`]: headerKey() }, server, { allowRedirect: () => true });
    await fetch(`${API}/a/1`);
    expect(server.sent.map((s) => [s.url, s.headers.get('x-api-key')])).toStrictEqual([
      [`${API}/a/1`, 'k'],
      ['https://other.example/x', null],
      [`${API}/a/2`, null],
    ]);
  });

  it('removes the placed query parameter from the Location (row 47)', async () => {
    // Spec row 47.
    const location = 'https://other.example/mcp?api_key=query-secret&x=1';
    const allowAll = fakeServer((_url, n) => (n === 0 ? redirect(location) : new Response('ok')));
    await client({ [API]: queryKey('query-secret') }, allowAll, { allowRedirect: () => true }).fetch(`${API}/mcp`);
    expect(allowAll.sent[1].url).toBe('https://other.example/mcp?x=1');

    const byDefault = fakeServer(() => redirect(location));
    const error = await rejection(client({ [API]: queryKey('query-secret') }, byDefault).fetch(`${API}/mcp`));
    expect((error as CredentialPlacementError).reason).toBe('redirect_refused');
    expect(error.message).not.toContain('query-secret');
  });

  it('stops at the 11th redirect (row 51)', async () => {
    // Spec row 51.
    const server = fakeServer(() => redirect('/a'));
    const { fetch } = client({ [API]: headerKey() }, server);
    const error = await rejection(fetch(`${API}/a`));
    expect((error as CredentialPlacementError).reason).toBe('too_many_redirects');
    expect(server.sent).toHaveLength(11);
  });

  it('returns a redirect with the placed query parameter removed when redirect is manual', async () => {
    const server = fakeServer(() => redirect('/next?api_key=query-secret&x=1#f'));
    const { fetch } = client({ [API]: queryKey('query-secret') }, server);
    const response = await fetch(`${API}/a`, { redirect: 'manual' });
    expect(response.status).toBe(302);
    expect(response.headers.get('location')).toBe('/next?x=1#f');
    expect(server.sent).toHaveLength(1);
  });

  it('throws on a redirect when redirect is error', async () => {
    const server = fakeServer(() => redirect('/next'));
    const { fetch } = client({ [API]: headerKey() }, server);
    await expect(fetch(`${API}/a`, { redirect: 'error' })).rejects.toThrow(TypeError);
    expect(server.sent).toHaveLength(1);
  });

  it.each([
    [303, 'POST', 'GET', null],
    [302, 'POST', 'GET', null],
    [307, 'POST', 'POST', 'payload'],
    [308, 'PUT', 'PUT', 'payload'],
  ])('a %i after %s sends %s with body %j', async (status, method, hopMethod, hopBody) => {
    const server = fakeServer((_url, n) => (n === 0 ? redirect('/next', status) : new Response('ok')));
    const { fetch } = client({ [API]: headerKey() }, server);
    await fetch(`${API}/a`, { method, body: 'payload', headers: { 'Content-Type': 'text/plain' } });
    expect(server.sent[1]).toMatchObject({ method: hopMethod, body: hopBody });
    expect(server.sent[1].headers.has('content-type')).toBe(hopBody !== null);
    expect(server.sent[1].headers.get('x-api-key')).toBe('k');
  });
});
