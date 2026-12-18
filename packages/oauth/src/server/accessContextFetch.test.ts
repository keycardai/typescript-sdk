import { jest } from '@jest/globals';
import { createHash } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import { AccessContext } from './accessContext.js';
import { hasDotSegment, normalizePath, type AccessContextFetchOptions } from './accessContextFetch.js';
import { defaultAllowRedirect } from '../credentialPlacement.js';
import { CredentialPlacementError, ResourceAccessError } from '../errors.js';
import type { TokenResponse } from '../tokenExchange.js';

// The "Sending requests" rows of the AccessContext spec,
// specs/delegated-access/access-context.md in keycard-sdk-spec. A case for a
// spec row starts its title with the row. Tests use a fake base fetch or a
// loopback server.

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

interface Summary {
  url: string;
  authorization: string | null;
  apiKey: string | null;
  cookie: string | null;
}

/** The fields of a sent request that can hold a placed credential. */
function summary(s: Sent): Summary {
  return {
    url: s.url,
    authorization: s.headers.get('authorization'),
    apiKey: s.headers.get('x-api-key'),
    cookie: s.headers.get('cookie'),
  };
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

/**
 * Awaits a rejection and checks that it is a CredentialPlacementError with
 * `reason` and `tokenType`. A non-empty token type is also in the message.
 */
async function placementRejection(
  promise: Promise<unknown>,
  reason: string,
  tokenType = '',
): Promise<CredentialPlacementError> {
  const error = await rejection(promise);
  expect(error).toBeInstanceOf(CredentialPlacementError);
  expect(error).toMatchObject({ reason, tokenType });
  if (tokenType) expect(error.message).toContain(`token_type "${tokenType}"`);
  return error as CredentialPlacementError;
}

describe('AccessContext.httpClient applying', () => {
  // Each row: the token for API, the request, and what the server receives.
  const rows: [string, TokenResponse, string, RequestInit, (s: Sent) => void][] = [
    [
      'row 17: a scheme placement replaces Authorization',
      apiKey({ in: 'scheme', name: 'Token' }),
      `${API}/x`,
      { headers: { Authorization: 'Bearer old' } },
      (s) => expect(s.headers.get('authorization')).toBe('Token k'),
    ],
    [
      'row 18: a header placement removes Authorization',
      headerKey(),
      `${API}/x`,
      { headers: { Authorization: 'Bearer old' } },
      (s) => {
        expect(s.headers.get('x-api-key')).toBe('k');
        expect(s.headers.has('authorization')).toBe(false);
      },
    ],
    [
      'row 19: a query placement removes Authorization',
      queryKey(),
      `${API}/x`,
      { headers: { Authorization: 'Bearer old' } },
      (s) => {
        expect(s.url).toBe(`${API}/x?api_key=k`);
        expect(s.headers.has('authorization')).toBe(false);
      },
    ],
    [
      'row 20: a header placement replaces a header of any case',
      headerKey(),
      `${API}/x`,
      { headers: { 'x-api-key': 'old' } },
      (s) => expect(s.headers.get('x-api-key')).toBe('k'),
    ],
    [
      'row 21: a query value is form-encoded at the end',
      queryKey('a b&c'),
      `${API}/mcp?x=1`,
      {},
      (s) => expect(s.url).toBe(`${API}/mcp?x=1&api_key=a+b%26c`),
    ],
    [
      'row 22: a query placement replaces every parameter of its name',
      queryKey(),
      `${API}/mcp?api_key=old&x=1&api_key=old2&y=%2F`,
      {},
      (s) => expect(s.url).toBe(`${API}/mcp?x=1&y=%2F&api_key=k`),
    ],
    [
      'row 23: query names compare form-decoded and with case',
      queryKey(),
      `${API}/mcp?api%5Fkey=old&API_KEY=1`,
      {},
      (s) => expect(s.url).toBe(`${API}/mcp?API_KEY=1&api_key=k`),
    ],
    [
      'row 24: a cookie placement goes at the end',
      apiKey({ in: 'cookie', name: 'X-API-KEY' }),
      `${API}/x`,
      { headers: { Cookie: 'a=1; X-API-KEY=old; b=2' } },
      (s) => expect(s.headers.get('cookie')).toBe('a=1; b=2; X-API-KEY=k'),
    ],
    [
      'row 25: cookie names compare with case',
      apiKey({ in: 'cookie', name: 'X-API-KEY' }),
      `${API}/x`,
      { headers: { Cookie: 'x-api-key=1' } },
      (s) => expect(s.headers.get('cookie')).toBe('x-api-key=1; X-API-KEY=k'),
    ],
    [
      'row 26: two Cookie headers become one',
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
  it('row 27: refuses a token it cannot place', async () => {
    const server = fakeServer();
    const { fetch } = client({ [API]: { accessToken: 'k', tokenType: 'Keycard-API-Key' } }, server);
    await placementRejection(fetch(`${API}/x`), 'invalid_method', 'Keycard-API-Key');
    expect(server.sent).toHaveLength(0);
  });

  it('row 28: refuses an http resource that is not loopback', async () => {
    const server = fakeServer();
    const { fetch } = client({ 'http://api.example': { accessToken: 'k', tokenType: 'Bearer' } }, server);
    await placementRejection(fetch('http://api.example/x'), 'invalid_origin', 'Bearer');
    expect(server.sent).toHaveLength(0);
  });

  it('row 34a: throws a recorded resource error before it checks the origin', async () => {
    const server = fakeServer();
    const ctx = new AccessContext();
    ctx.setResourceError('http://api.example', { message: 'denied' });
    const error = await rejection(ctx.httpClient({ fetch: server.fetch })('http://api.example/x'));
    expect(error).toBeInstanceOf(ResourceAccessError);
    expect((error as ResourceAccessError).errorType).toBe('resource_error');
    expect(server.sent).toHaveLength(0);
  });

  it('row 29: sends a request unchanged when no resource is a URL', async () => {
    const server = fakeServer();
    const bearer = { accessToken: 'k', tokenType: 'Bearer' };
    const { fetch } = client({ 'api.example': bearer, 'urn:example:api': bearer }, server);
    const init = { headers: { 'X-Mine': '1' } };
    await fetch(`${API}/x`, init);
    expect(server.mock).toHaveBeenCalledWith(`${API}/x`, expect.objectContaining({ redirect: 'manual' }));
    expect(server.sent[0].headers.get('x-mine')).toBe('1');
    expect(server.sent[0].headers.has('authorization')).toBe(false);
  });

  it.each(['http://localhost:8080', 'http://127.0.0.1', 'http://[::1]:3000'])(
    'row 30: sends to the loopback http resource %s',
    async (resource) => {
      const server = fakeServer();
      const { fetch } = client({ [resource]: { accessToken: 't', tokenType: 'Bearer' } }, server);
      await fetch(`${resource}/x`);
      expect(server.sent[0].headers.get('authorization')).toBe('Bearer t');
    },
  );

  it('row 31: matches a resource with the default port', async () => {
    const server = fakeServer();
    const { fetch } = client({ 'https://api.example:443': { accessToken: 't', tokenType: 'Bearer' } }, server);
    await fetch(`${API}/mcp`);
    expect(server.sent[0].headers.get('authorization')).toBe('Bearer t');
  });

  it('row 32: sends a request to another origin unchanged', async () => {
    const server = fakeServer();
    const { fetch } = client({ [API]: headerKey() }, server);
    const request = new Request('https://other.example/x', {
      method: 'PUT',
      headers: { Authorization: 'Bearer app', 'X-Mine': '1' },
      body: 'payload',
      credentials: 'include',
    });
    await fetch(request);
    expect(server.sent[0].headers.get('authorization')).toBe('Bearer app');
    expect(server.sent[0].headers.has('x-api-key')).toBe(false);
    expect(server.sent).toHaveLength(1);
    expect(server.sent[0]).toMatchObject({ url: request.url, method: 'PUT', body: 'payload' });
    expect(server.sent[0].headers.get('x-mine')).toBe('1');
    expect(server.mock.mock.calls[0][1]?.redirect).toBe('manual');
    expect(server.mock.mock.calls[0][0]).toBe(request);
    expect(request.credentials).toBe('include');
  });

  // Each row: the tokens, the request path, and the X-API-Key value the server receives (null for none).
  const matching: [string, Record<string, TokenResponse>, string, string | null][] = [
    ['row 33: the longest path wins', { [`${API}/a`]: headerKey('ka'), [`${API}/a/b`]: headerKey('kab') }, '/a/b/c', 'kab'],
    ['row 33: a shorter path matches', { [`${API}/a`]: headerKey('ka'), [`${API}/a/b`]: headerKey('kab') }, '/a/x', 'ka'],
    ['row 33: a prefix is not a path match', { [`${API}/a`]: headerKey('ka'), [`${API}/a/b`]: headerKey('kab') }, '/ab', null],
    ['row 33a: a trailing slash matches the bare path', { [`${API}/mcp/`]: headerKey() }, '/mcp', 'k'],
    ['row 33a: a trailing slash matches below it', { [`${API}/mcp/`]: headerKey() }, '/mcp/x', 'k'],
    ['row 33a: a trailing slash is still a segment boundary', { [`${API}/mcp/`]: headerKey() }, '/mcpx', null],
    ['row 33b: an origin resource matches every path', { [API]: headerKey() }, '/x', 'k'],
    ['row 33b: an origin resource with a slash matches every path', { [`${API}/`]: headerKey() }, '/x', 'k'],
    ['row 49: ..b is not a dot segment', { [`${API}/a`]: headerKey() }, '/a/..b/x', 'k'],
    ['row 49a: %2F stays in the path', { [`${API}/api/v4`]: headerKey() }, '/api/v4/projects/group%2Fproject', 'k'],
    ['row 49b: escapes compare with uppercase hex', { [`${API}/api/v4/projects/team%2Fapp`]: headerKey() }, '/api/v4/projects/team%2fapp/issues', 'k'],
    ['row 49b: an escape is not a segment boundary', { [`${API}/api/v4/projects/team%2Fapp`]: headerKey() }, '/api/v4/projects/team%2Fapp%2Fsub/issues', null],
    ['row 49c: %2F is not a segment boundary', { [`${API}/api/v4/groups/team`]: headerKey() }, '/api/v4/groups/team%2Fsub/projects', null],
    ['row 49d: an unreserved escape is decoded', { [`${API}/%7Euser`]: headerKey() }, '/~user/x', 'k'],
  ];

  it.each(matching)('%s', async (_name, tokens, path, expected) => {
    const server = fakeServer();
    const { fetch } = client(tokens, server);
    await fetch(`${API}${path}`);
    expect(server.sent[0].headers.get('x-api-key')).toBe(expected);
    expect(new URL(server.sent[0].url).pathname).toBe(new URL(`${API}${path}`).pathname);
  });

  it('row 33c: refuses two resources with the same longest path', async () => {
    const server = fakeServer();
    const { fetch } = client({ [`${API}/mcp`]: headerKey(), [`${API}/mcp/`]: headerKey() }, server);
    await placementRejection(fetch(`${API}/mcp/x`), 'ambiguous_resource');
    expect(server.sent).toHaveLength(0);
  });

  it('row 34: throws a recorded resource error', async () => {
    const server = fakeServer();
    const ctx = new AccessContext();
    ctx.setResourceError(API, { message: 'denied' });
    const error = await rejection(ctx.httpClient({ fetch: server.fetch })(`${API}/x`));
    expect(error).toBeInstanceOf(ResourceAccessError);
    expect((error as ResourceAccessError).errorType).toBe('resource_error');
    expect(server.sent).toHaveLength(0);
  });

  it.each([`${API}/x`, 'https://other.example/x'])('row 35: throws a global error for %s', async (url) => {
    const server = fakeServer();
    const ctx = new AccessContext();
    ctx.setError({ message: 'zone down' });
    const error = await rejection(ctx.httpClient({ fetch: server.fetch })(url));
    expect(error).toBeInstanceOf(ResourceAccessError);
    expect((error as ResourceAccessError).errorType).toBe('global_error');
    expect(server.sent).toHaveLength(0);
  });

  it('keeps a query parameter whose name is not valid percent-encoding', async () => {
    const server = fakeServer();
    const { fetch } = client({ [API]: queryKey() }, server);
    await fetch(`${API}/x?%zz=1&api_key=old`);
    expect(server.sent[0].url).toBe(`${API}/x?%zz=1&api_key=k`);
  });

  it('refuses a token_type that is not a string with unsupported_token_type', async () => {
    const server = fakeServer();
    const { fetch } = client({ [API]: { accessToken: 'k', tokenType: 7 as unknown as string } }, server);
    await placementRejection(fetch(`${API}/x`), 'unsupported_token_type');
    expect(server.sent).toHaveLength(0);
  });

  it('throws a send error unchanged on a hop without the credential', async () => {
    const failure = new TypeError('connect ECONNREFUSED');
    const send = jest.fn(async (input: RequestInfo | URL) => {
      if (String(input).startsWith(API)) return redirect('https://other.example/x');
      throw failure;
    });
    const ctx = new AccessContext({ [API]: queryKey('query-secret') });
    const fetch = ctx.httpClient({ fetch: send as unknown as typeof globalThis.fetch, allowRedirect: () => true });
    const error = await rejection(fetch(`${API}/mcp`));
    expect(error).toBe(failure);
    expect(send.mock.calls.map(([input]) => String(input))).toStrictEqual([`${API}/mcp?api_key=query-secret`, 'https://other.example/x']);
  });

  it('row 36: uses a token set after the client is made', async () => {
    const server = fakeServer();
    const { ctx, fetch } = client({ [API]: headerKey('old') }, server);
    ctx.setToken(API, headerKey('new'));
    await fetch(`${API}/x`);
    expect(server.sent[0].headers.get('x-api-key')).toBe('new');
  });

  // Each row: the token, and the error the base fetch throws for the sent
  // URL. Each error holds the credential, as those of node-fetch, Bun and a
  // custom fetch can.
  const sendErrors: [string, TokenResponse, (url: string) => unknown][] = [
    [
      'the URL in the message and the cause message',
      queryKey('query-secret'),
      (url) => new TypeError(`request to ${url} failed`, { cause: new Error(`connect ECONNREFUSED for ${url}`) }),
    ],
    ['the URL in a path field', queryKey('query-secret'), (url) => Object.assign(new TypeError('Unable to connect'), { path: url })],
    ['a header value in a field', headerKey('header-secret'), () => Object.assign(new TypeError('failed'), { headers: 'X-API-Key: header-secret' })],
    ['the URL in a read-only message', queryKey('query-secret'), (url) => new DOMException(`failed ${url}`, 'NetworkError')],
    ['the URL in a thrown string', queryKey('query-secret'), (url) => `failed ${url}`],
  ];

  it.each(sendErrors)('row 37: replaces a send error with %s by a TypeError that names only the host', async (_name, token, makeError) => {
    const send = jest.fn(async (input: RequestInfo | URL) => {
      throw makeError(String(input));
    });
    const ctx = new AccessContext({ [API]: token });
    const error = await rejection(ctx.httpClient({ fetch: send as unknown as typeof fetch })(`${API}/mcp`));
    expect(error).toBeInstanceOf(TypeError);
    expect([error.message, error.cause]).toStrictEqual(['fetch failed: request to host "api.example" failed', undefined]);
    expect(Object.getOwnPropertyNames(error).sort()).toStrictEqual(['message', 'stack']);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it('throws the abort reason when the signal aborts during the send', async () => {
    const controller = new AbortController();
    const reason = new Error('stop');
    const send = jest.fn(async (input: RequestInfo | URL) => {
      controller.abort(reason);
      throw new DOMException(`aborted ${String(input)}`, 'AbortError');
    });
    const ctx = new AccessContext({ [API]: queryKey('query-secret') });
    const error = await rejection(ctx.httpClient({ fetch: send as unknown as typeof fetch })(`${API}/mcp`, { signal: controller.signal }));
    expect(error).toBe(reason);
  });

  it('rejects with the timeout reason and cancels the body while it reads a stalled request body', async () => {
    const server = fakeServer();
    const { fetch } = client({ [API]: headerKey() }, server);
    let canceled: unknown;
    const body = new ReadableStream({
      start: (controller) => controller.enqueue(new TextEncoder().encode('a')),
      cancel: (reason) => {
        canceled = reason;
      },
    });
    const init = { method: 'POST', body, duplex: 'half', signal: AbortSignal.timeout(50) };
    const error = await rejection(fetch(`${API}/x`, init as RequestInit));
    expect(error.name).toBe('TimeoutError');
    expect(canceled).toBe(error);
    expect(server.sent).toHaveLength(0);
  });

  it('rejects with the abort reason when the signal is already aborted', async () => {
    const server = fakeServer();
    const { fetch } = client({ [API]: headerKey() }, server);
    const reason = new Error('stop');
    const error = await rejection(fetch(`${API}/x`, { method: 'POST', body: 'payload', signal: AbortSignal.abort(reason) }));
    expect(error).toBe(reason);
    expect(server.sent).toHaveLength(0);
  });

  it('row 52: works when read off the context and called alone', async () => {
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

  it('passes the caller init fields to every hop, except the ones the client sets', async () => {
    const dispatcher = { proxy: 'http://proxy.example' };
    const server = fakeServer((_url, n) => (n === 0 ? redirect('/next') : new Response('ok')));
    const { fetch } = client({ [API]: queryKey() }, server);
    await fetch(`${API}/a`, {
      method: 'GET',
      headers: { Authorization: 'Bearer app', 'X-Mine': '1' },
      redirect: 'follow',
      keepalive: true,
      cache: 'no-store',
      dispatcher,
    } as RequestInit);

    expect(server.mock).toHaveBeenCalledTimes(2);
    for (const [, init] of server.mock.mock.calls) {
      expect(init).toMatchObject({ keepalive: true, cache: 'no-store', redirect: 'manual', body: null });
      expect((init as { dispatcher?: unknown }).dispatcher).toBe(dispatcher);
    }
    expect(server.sent.map((s) => [s.url, s.headers.get('authorization'), s.headers.get('x-mine')])).toStrictEqual([
      [`${API}/a?api_key=k`, null, '1'],
      [`${API}/next?api_key=k`, null, '1'],
    ]);
  });

  it('removes a placed query parameter from response.url', async () => {
    const server = fakeServer();
    const { fetch } = client({ [API]: queryKey('query-secret') }, server);
    const response = await fetch(`${API}/x?y=1`);
    expect(response.url).toBe(`${API}/x?y=1`);
  });
});

describe('AccessContext.httpClient response URL with the global fetch', () => {
  // Node's fetch keeps the sent URL inside the Response, and clone() reads it
  // from there, so this needs a real fetch and server.
  let server: http.Server;
  let origin: string;
  const authorizationByHop: Array<[string, string | undefined]> = [];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      if (req.url === '/upload') {
        req.once('data', () => res.end('received'));
        return;
      }
      if (req.url?.startsWith('/r')) res.writeHead(302, { location: '/x?y=1' });
      if (req.url && ['/no-resource/x', '/no-resource/y', '/no-resource/z'].includes(req.url)) {
        authorizationByHop.push([req.url, req.headers.authorization]);
        if (req.url === '/no-resource/x') res.writeHead(302, { location: '/no-resource/y' });
        if (req.url === '/no-resource/y') res.writeHead(302, { location: '/no-resource/z' });
      }
      res.end('ok');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });

  // Each row: the request path, the init, and the path and redirected flag of the response.
  it.each([
    ['/x?y=1', {}, '/x?y=1', false],
    ['/r', {}, '/x?y=1', true],
    ['/r', { redirect: 'manual' }, '/r', false],
  ] as [string, RequestInit, string, boolean][])(
    '%s %j: url and clone().url do not have the query credential',
    async (path, init, expectedPath, redirected) => {
      const ctx = new AccessContext({ [origin]: queryKey('query-secret') });
      const response = await ctx.fetch(`${origin}${path}`, init);
      const responses = [response, response.clone(), response.clone().clone()];
      expect(responses.map((r) => [r.url, r.redirected])).toStrictEqual(
        responses.map(() => [`${origin}${expectedPath}`, redirected]),
      );
      expect(await response.clone().text()).toBe('ok');
    },
  );

  it('row 46d: keeps caller Authorization on the first no-resource request and removes it from every redirect hop', async () => {
    const ctx = new AccessContext({ [API]: headerKey() });
    const response = await ctx.fetch(`${origin}/no-resource/x`, {
      mode: 'same-origin',
      headers: [['Authorization', 'Bearer app'], ['aUtHoRiZaTiOn', 'Bearer second']],
    });
    expect(await response.text()).toBe('ok');
    expect([response.url, response.redirected]).toEqual([`${origin}/no-resource/z`, true]);
    expect(authorizationByHop).toStrictEqual([
      ['/no-resource/x', 'Bearer app, Bearer second'],
      ['/no-resource/y', undefined],
      ['/no-resource/z', undefined],
    ]);
  });

  it('sends an unmatched streaming upload before the stream closes', async () => {
    const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
    const writer = writable.getWriter();
    const request = new Request(`${origin}/upload`, {
      method: 'POST', body: readable, duplex: 'half', signal: AbortSignal.timeout(2_000),
    } as RequestInit);
    const response = new AccessContext({}).fetch(request);
    void writer.write(new TextEncoder().encode('payload')).catch(() => {});
    try {
      expect(await (await response).text()).toBe('received');
    } finally {
      await writer.close().catch(() => {});
    }
  });

  it('checks the final unmatched redirect response against the strongest integrity digest', async () => {
    const sha256 = createHash('sha256').update('ok').digest('base64');
    const sha512 = createHash('sha512').update('ok').digest('base64');
    const wrongSha512 = createHash('sha512').update('not ok').digest('base64');
    const fetch = new AccessContext({}).fetch;
    const input = `${origin}/r`;
    const response = await fetch(new Request(input, { integrity: `sha512-${sha512}` }));
    expect(response.redirected).toBe(true);
    expect(await response.text()).toBe('ok');
    await expect(fetch(input, { integrity: `sha256-${sha256} sha512-${wrongSha512}` }))
      .rejects.toThrow('integrity mismatch');
  });

  it('uses Node Web Crypto to verify an unmatched redirect without global crypto', async () => {
    const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
    Object.defineProperty(globalThis, 'crypto', { configurable: true, value: undefined });
    try {
      const digest = createHash('sha256').update('ok').digest('base64');
      const response = await new AccessContext({}).fetch(`${origin}/r`, { integrity: `sha256-${digest}` });
      expect(response.redirected).toBe(true);
      expect(await response.text()).toBe('ok');
    } finally {
      if (descriptor) Object.defineProperty(globalThis, 'crypto', descriptor);
      else Reflect.deleteProperty(globalThis, 'crypto');
    }
  });

  it('recognizes uppercase integrity algorithms and ignores unsupported ones on unmatched redirects', async () => {
    const digest = createHash('sha256').update('ok').digest('base64');
    const fetch = new AccessContext({}).fetch;
    await expect(fetch(`${origin}/r`, { integrity: 'SHA256-bad' })).rejects.toThrow('integrity mismatch');
    for (const integrity of [`SHA256-${digest}`, 'sha1-unsupported']) {
      const response = await fetch(`${origin}/r`, { integrity });
      expect(response.redirected).toBe(true);
      expect(await response.text()).toBe('ok');
    }
  });
});

describe('AccessContext.httpClient paths', () => {
  const tokens = { [`${API}/a`]: headerKey('ka'), [`${API}/b`]: headerKey('kb') };

  it.each([
    '/a/%2e%2e/b/x',
    '/a/../b/x',
    '/a/%2E/x',
    '/a/./x',
    '/a/%2e%2e%2fb/x',
    '/a/%2E%2E%2Fb/x',
  ])('rows 48, 48a: refuses %s with invalid_path', async (path) => {
    const server = fakeServer();
    const { fetch } = client(tokens, server);
    await placementRejection(fetch(`${API}${path}`), 'invalid_path');
    expect(server.sent).toHaveLength(0);
  });

  it('row 50: refuses a redirect hop with a dot segment', async () => {
    const server = fakeServer(() => redirect('/a/%2e%2e/b'));
    const { fetch } = client(tokens, server);
    await placementRejection(fetch(`${API}/a`), 'invalid_path');
    expect(server.sent).toHaveLength(1);
  });

  // Inputs where a string reading of the URL and the WHATWG URL parser can
  // disagree. The parser drops leading and trailing C0 controls and spaces,
  // removes tab, CR and LF, reads \ as /, ignores the number of slashes after
  // an http(s) scheme, and removes dot segments. Each row: the raw URL, and
  // the URL sent with the /a credential, or null when the client refuses it
  // with invalid_path.
  it.each([
    [`${API}/a\\..\\b/x`, null],
    [`${API}/a/.\t./b/x`, null],
    [`${API}/a/.\n./b/x`, null],
    [`${API}/a/.\r./b/x`, null],
    [` ${API}/a/../b/x`, null],
    [`\u0001${API}/a/../b/x`, null],
    ['https:\\\\api.example\\a\\..\\b\\x', null],
    ['https:api.example/a/../b/x', null],
    ['https:/api.example/a/../b/x', null],
    ['https:///api.example/a/../b/x', null],
    ['https://u:p@api.example/a/../b/x', null],
    ['HTTPS://api.example/a/../b/x', null],
    [`${API}/a/.%2e/b/x`, null],
    [`${API}/a/%2E./b/x`, null],
    [`${API}/a/x?q=/../`, `${API}/a/x?q=/../`],
    [`${API}/a/..x`, `${API}/a/..x`],
  ])('%j sends %j', async (raw, expected) => {
    const server = fakeServer();
    const { fetch } = client(tokens, server);
    if (expected === null) {
      await placementRejection(fetch(raw), 'invalid_path');
      expect(server.sent).toHaveLength(0);
    } else {
      await fetch(raw);
      expect(server.sent.map(summary)).toStrictEqual([{ url: expected, authorization: null, apiKey: 'ka', cookie: null }]);
    }
  });

  it.each(['\\a\\..\\b', '/a/.\t./b'])('refuses a redirect hop to %j with invalid_path', async (location) => {
    const server = fakeServer(() => redirect(location));
    const { fetch } = client(tokens, server);
    await placementRejection(fetch(`${API}/a`), 'invalid_path');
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
    ['/a/%252e%252e/b', false],
    ['/a/%41%2e/b', false],
    ['/a/x%2F../b', true],
    ['/a/%ff/../b', true],
    ['/a/..%5cadmin', false],
    ['/a/..;/admin', false],
    ['/', false],
  ])('hasDotSegment(%j) is %j', (input, expected) => {
    expect(hasDotSegment(input)).toBe(expected);
  });
});

describe('AccessContext.httpClient redirects', () => {
  it.each(['https://other.example/mcp', 'http://api.example/mcp', 'https://api.example:8443/mcp'])(
    'row 38: refuses a redirect to %s by default',
    async (location) => {
      const server = fakeServer(() => redirect(location));
      const { fetch } = client({ [API]: headerKey() }, server);
      const error = await placementRejection(fetch(`${API}/mcp`), 'redirect_refused', 'Keycard-API-Key');
      expect(error.message).toContain(new URL(location).host);
      expect(error.message).not.toContain(location);
      expect(server.sent).toHaveLength(1);
    },
  );

  it('row 39: does not put a query credential in a redirect error', async () => {
    const server = fakeServer(() => redirect('https://other.example/mcp?api_key=query-secret'));
    const { fetch } = client({ [API]: queryKey('query-secret') }, server);
    const error = await placementRejection(fetch(`${API}/mcp`), 'redirect_refused', 'Keycard-API-Key');
    expect(error.message).not.toContain('query-secret');
  });

  it('row 40: follows a redirect to the same origin with the header once', async () => {
    const server = fakeServer((_url, n) => (n === 0 ? redirect('https://api.example:443/mcp') : new Response('ok')));
    const { fetch } = client({ [API]: headerKey() }, server);
    const response = await fetch(`${API}/old`);
    expect(server.sent.map((s) => s.url)).toStrictEqual([`${API}/old`, `${API}/mcp`]);
    expect(server.sent[1].headers.get('x-api-key')).toBe('k');
    expect(response.redirected).toBe(true);
  });

  it('row 41: places the query credential on the hop', async () => {
    const server = fakeServer((_url, n) => (n === 0 ? redirect('/mcp') : new Response('ok')));
    const { fetch } = client({ [API]: queryKey() }, server);
    await fetch(`${API}/old`);
    expect(server.sent[1].url).toBe(`${API}/mcp?api_key=k`);
  });

  it('row 42: calls allowRedirect with each hop', async () => {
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
    await placementRejection(fetch(`${API}/a`), 'redirect_refused', 'Keycard-API-Key');
    expect(calls).toStrictEqual([
      [`${API}/a`, `${API}/b`],
      [`${API}/b`, 'https://other.example/c'],
    ]);
    expect(server.sent).toHaveLength(2);
  });

  it('row 43: refuses a hop allowRedirect refuses', async () => {
    const server = fakeServer(() => redirect('/other'));
    const { fetch } = client({ [API]: headerKey() }, server, { allowRedirect: () => false });
    await placementRejection(fetch(`${API}/x`), 'redirect_refused', 'Keycard-API-Key');
    expect(server.sent).toHaveLength(1);
  });

  it('row 44: removes every placed field on a hop to another origin', async () => {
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

  it('row 45: does not send one resource credential to another resource', async () => {
    const server = fakeServer((_url, n) => (n === 0 ? redirect('/b/2') : new Response('ok')));
    const { fetch } = client({ [`${API}/a`]: headerKey('ka'), [`${API}/b`]: headerKey('kb') }, server);
    await fetch(`${API}/a/1`);
    expect(server.sent[1].url).toBe(`${API}/b/2`);
    expect(server.sent[1].headers.has('x-api-key')).toBe(false);
  });

  it('row 46: a request without a credential follows its redirect into a resource without the credential', async () => {
    const server = fakeServer((url) => (url.origin === 'https://other.example' ? redirect(`${API}/x`) : new Response('ok')));
    const { fetch } = client({ [API]: headerKey() }, server);
    await fetch('https://other.example/x');
    expect(server.mock).toHaveBeenNthCalledWith(1, 'https://other.example/x', expect.objectContaining({ redirect: 'manual' }));
    expect(server.sent.map(summary)).toStrictEqual([
      { url: 'https://other.example/x', authorization: null, apiKey: null, cookie: null },
      { url: `${API}/x`, authorization: null, apiKey: null, cookie: null },
    ]);
  });

  it.each([API, 'https://other.example'])('refuses a cross-origin redirect from %s with request mode same-origin', async (origin) => {
    const server = fakeServer((_url, n) => n === 0 ? redirect('https://elsewhere.example/y') : new Response('ok'));
    const allowRedirect = jest.fn(() => true);
    const { fetch } = client({ [API]: headerKey() }, server, { allowRedirect });
    const request = new Request(`${origin}/x`, { mode: 'same-origin' });
    await expect(fetch(request)).rejects.toThrow(TypeError);
    expect(allowRedirect).toHaveBeenCalledTimes(origin === API ? 1 : 0);
    expect(server.sent.map(({ url }) => url)).toStrictEqual([`${origin}/x`]);
  });

  it('row 38: reports a policy refusal before enforcing same-origin mode', async () => {
    const server = fakeServer(() => redirect('https://elsewhere.example/y'));
    const { fetch } = client({ [API]: headerKey() }, server, { allowRedirect: () => false });
    await placementRejection(fetch(`${API}/x`, { mode: 'same-origin' }), 'redirect_refused', 'Keycard-API-Key');
    expect(server.sent.map(({ url }) => url)).toStrictEqual([`${API}/x`]);
  });

  it.each([307, 308])('does not replay an unmatched streaming request body after a %i', async (status) => {
    const server = fakeServer(() => redirect('/next', status));
    const { fetch } = client({}, server);
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('payload'));
        controller.close();
      },
    });
    const request = new Request(`${API}/x`, { method: 'POST', body, duplex: 'half' } as RequestInit);
    await expect(fetch(request)).rejects.toThrow(TypeError);
    expect(server.sent.map(({ url, body }) => [url, body])).toStrictEqual([[`${API}/x`, 'payload']]);
  });

  it.each([
    ['ArrayBuffer', (bytes: Uint8Array<ArrayBuffer>) => bytes.buffer],
    ['typed array slice', (bytes: Uint8Array<ArrayBuffer>) => bytes.subarray(1, 4)],
  ] as const)('replays the original bytes of an unmatched %s request body after caller mutation', async (kind, selectBody) => {
    const server = fakeServer((_url, n) => n === 0 ? redirect('/next', 307) : new Response('ok'));
    const { fetch } = client({}, server);
    const bytes = new TextEncoder().encode('[old]');
    const response = fetch(`${API}/x`, { method: 'POST', body: selectBody(bytes) });
    bytes.set(new TextEncoder().encode('[new]'));
    await response;
    const expected = kind === 'ArrayBuffer' ? '[old]' : 'old';
    expect(server.sent.map(({ body }) => body)).toStrictEqual([expected, expected]);
  });

  it('preserves Request properties on the first unmatched request and forwards cf to the redirect', async () => {
    const server = fakeServer((_url, n) => n === 0 ? redirect('/next') : new Response('ok'));
    const { fetch } = client({}, server);
    const request = Object.assign(new Request(`${API}/x`), { cf: { cacheTtl: 5 }, platformProperty: true });
    await fetch(request);
    expect(server.mock.mock.calls[0][0]).toBe(request);
    expect(server.mock.mock.calls[1][1]).toMatchObject({ cf: request.cf });
  });

  it('drops a caller Host header only when an unmatched redirect changes origin', async () => {
    const server = fakeServer((_url, n) => n === 0 ? redirect('/next') : n === 1
      ? redirect('https://elsewhere.example/y') : new Response('ok'));
    const { fetch } = client({}, server);
    await fetch(`${API}/x`, { headers: { Host: 'virtual.example' } });
    expect(server.sent.map(({ url, headers }) => [url, headers.get('host')])).toStrictEqual([
      [`${API}/x`, 'virtual.example'],
      [`${API}/next`, 'virtual.example'],
      ['https://elsewhere.example/y', null],
    ]);
  });

  it('disposes Node-readable redirect bodies and uses the custom final response clone', async () => {
    const body = Readable.from(['redirect']);
    const first = { status: 302, headers: new Headers({ location: '/next' }), body };
    const final = () => ({
      status: 200,
      headers: new Headers(),
      async text() { return 'ok'; },
      clone: final,
    });
    const fetch = new AccessContext({}).httpClient({
      fetch: async (input) => (String(input).endsWith('/x') ? first : final()) as unknown as Response,
    });
    const response = await fetch(`${API}/x`);
    expect(body.destroyed).toBe(true);
    for (const result of [response, response.clone(), response.clone().clone()]) {
      expect([result.url, result.redirected, await result.text()]).toEqual([`${API}/next`, true, 'ok']);
    }
  });

  it('row 46a: does not restore the credential after a hop without it', async () => {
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

  it('row 46b: does not restore the credential after a hop to another origin', async () => {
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

  it('row 47: removes the placed query parameter from the Location', async () => {
    const location = 'https://other.example/mcp?api_key=query-secret&x=1';
    const allowAll = fakeServer((_url, n) => (n === 0 ? redirect(location) : new Response('ok')));
    await client({ [API]: queryKey('query-secret') }, allowAll, { allowRedirect: () => true }).fetch(`${API}/mcp`);
    expect(allowAll.sent[1].url).toBe('https://other.example/mcp?x=1');

    const byDefault = fakeServer(() => redirect(location));
    const error = await placementRejection(client({ [API]: queryKey('query-secret') }, byDefault).fetch(`${API}/mcp`), 'redirect_refused', 'Keycard-API-Key');
    expect(error.message).not.toContain('query-secret');
    expect(byDefault.sent).toHaveLength(1);
  });

  it('row 51: stops at the 11th redirect', async () => {
    const server = fakeServer(() => redirect('/a'));
    const { fetch } = client({ [API]: headerKey() }, server);
    await placementRejection(fetch(`${API}/a`), 'too_many_redirects', 'Keycard-API-Key');
    expect(server.sent).toHaveLength(11);
  });

  // Each row: the token for /a, and the first hop's URL, Authorization, X-API-Key and Cookie.
  const leaving: [string, TokenResponse, Summary][] = [
    ['row 46c: a header', headerKey(), { url: `${API}/a/1`, authorization: null, apiKey: 'k', cookie: 'session=1' }],
    ['Bearer', { accessToken: 'k', tokenType: 'Bearer' }, { url: `${API}/a/1`, authorization: 'Bearer k', apiKey: null, cookie: 'session=1' }],
    ['a scheme', apiKey({ in: 'scheme', name: 'Token' }), { url: `${API}/a/1`, authorization: 'Token k', apiKey: null, cookie: 'session=1' }],
    ['a cookie', apiKey({ in: 'cookie', name: 'X-API-KEY' }), { url: `${API}/a/1`, authorization: null, apiKey: null, cookie: 'session=1; X-API-KEY=k' }],
    ['a query parameter', queryKey(), { url: `${API}/a/1?api_key=k`, authorization: null, apiKey: null, cookie: 'session=1' }],
  ];

  it.each(leaving)('%s placement: removes the credential and the caller Authorization on a same-origin hop that leaves the resource', async (_name, token, first) => {
    const server = fakeServer((url) => (url.pathname === '/a/1' ? redirect('/public') : new Response('ok')));
    const { fetch } = client({ [`${API}/a`]: token }, server);
    await fetch(`${API}/a/1`, { headers: { Authorization: 'Bearer app', Cookie: 'session=1' } });
    expect(server.sent.map(summary)).toStrictEqual([
      first,
      { url: `${API}/public`, authorization: null, apiKey: null, cookie: 'session=1' },
    ]);
  });

  // A relative-path Location is resolved against the hop before the path
  // check, so its dot segments say where it goes.
  it.each([
    ['2', `${API}/a/2`, 'ka'],
    ['../b/2', `${API}/b/2`, null],
  ])('follows the relative Location %j to %s with X-API-Key %j', async (location, hop, key) => {
    const server = fakeServer((url) => (url.pathname === '/a/1' ? redirect(location) : new Response('ok')));
    const { fetch } = client({ [`${API}/a`]: headerKey('ka'), [`${API}/b`]: headerKey('kb') }, server);
    await fetch(`${API}/a/1`);
    expect(server.sent.map((s) => [s.url, s.headers.get('x-api-key')])).toStrictEqual([
      [`${API}/a/1`, 'ka'],
      [hop, key],
    ]);
  });

  it('removes the Cookie header on a hop without the credential when the placed cookie was the only one', async () => {
    const server = fakeServer((url) => (url.pathname === '/a/1' ? redirect('/public') : new Response('ok')));
    const { fetch } = client({ [`${API}/a`]: apiKey({ in: 'cookie', name: 'X-API-KEY' }) }, server);
    await fetch(`${API}/a/1`, { headers: { Cookie: 'X-API-KEY=caller' } });
    expect(server.sent.map(summary)).toStrictEqual([
      { url: `${API}/a/1`, authorization: null, apiKey: null, cookie: 'X-API-KEY=k' },
      { url: `${API}/public`, authorization: null, apiKey: null, cookie: null },
    ]);
  });

  it('returns a manual redirect unchanged when no query parameter is placed', async () => {
    const server = fakeServer(() => redirect('/b?x=1'));
    const { fetch } = client({ [API]: headerKey() }, server);
    const response = await fetch(`${API}/a`, { redirect: 'manual' });
    expect([response.status, response.headers.get('location'), response.url]).toStrictEqual([302, '/b?x=1', `${API}/a`]);
    expect(server.sent).toHaveLength(1);
  });

  it('returns a redirect with the placed query parameter removed when redirect is manual', async () => {
    const server = fakeServer(() => redirect('/next?api_key=query-secret&x=1#f'));
    const { fetch } = client({ [API]: queryKey('query-secret') }, server);
    const response = await fetch(`${API}/a`, { redirect: 'manual' });
    expect(response.status).toBe(302);
    expect(response.headers.get('location')).toBe('/next?x=1#f');
    expect(server.sent).toHaveLength(1);
  });

  // Each row: the status and Location values of the response, the redirect
  // mode, and the Location the caller gets. The client keeps only the first
  // Location value. Headers.get joins the values, so a later value would
  // otherwise sit inside the query of the first.
  it.each([
    [201, ['/items/7?api_key=query-secret&x=1'], 'follow', '/items/7?x=1'],
    [300, ['/items/7?api_key=query-secret'], 'follow', '/items/7'],
    [201, ['/b?api_key=query-secret', '/c?api_key=query-secret'], 'follow', '/b'],
    [302, ['http://other.example/landing?x=1', '/b?api_key=query-secret'], 'manual', 'http://other.example/landing?x=1'],
    [302, ['/b?api_key=query-secret', 'http://other.example/landing?x=1'], 'manual', '/b'],
  ] as [number, string[], RequestRedirect, string][])(
    'a %i with Location %j and redirect %s returns Location %j',
    async (status, locations, mode, expected) => {
      const server = fakeServer(() => new Response(null, { status, headers: locations.map((l) => ['location', l]) }));
      const { fetch } = client({ [API]: queryKey('query-secret') }, server);
      const response = await fetch(`${API}/a`, { redirect: mode });
      expect([response.status, response.headers.get('location')]).toStrictEqual([status, expected]);
      expect(server.sent).toHaveLength(1);
    },
  );

  it('follows the first of two Location headers', async () => {
    const locations = ['http://other.example/landing?x=1', '/b?api_key=query-secret'];
    const server = fakeServer((_url, n) =>
      n === 0 ? new Response(null, { status: 302, headers: locations.map((l) => ['location', l]) }) : new Response('ok'),
    );
    const { fetch } = client({ [API]: queryKey('query-secret') }, server, { allowRedirect: () => true });
    await fetch(`${API}/a`);
    expect(server.sent.map((s) => s.url)).toStrictEqual([`${API}/a?api_key=query-secret`, 'http://other.example/landing?x=1']);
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
