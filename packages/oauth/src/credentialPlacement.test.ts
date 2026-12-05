import { inspect } from 'node:util';
import { jest } from '@jest/globals';
import {
  applyCredential, CredentialPlacementError, defaultAllowRedirect, placeCredential,
} from './credentialPlacement.js';
import { ClientCredentialsClient } from './clientCredentials.js';
import { deserializeTokenResponse, TokenExchangeClient } from './tokenExchange.js';

const origin = 'https://api.example';
const header = (name = 'X-API-Key') => ({ in: 'header', name });
const query = (name = 'api_key') => ({ in: 'query', name });
const cookie = (name = 'X-API-KEY') => ({ in: 'cookie', name });
const scheme = (name = 'Sentry-Bearer') => ({ in: 'scheme', name });
const key = (method?: unknown, accessToken = 'k', tokenType = 'Keycard-API-Key') => ({ tokenType, method, accessToken });
const password = (
  method: unknown = { username: header('X-User'), password: query('pw') },
  username: string | undefined = 'id',
) => ({ tokenType: 'Keycard-Password', method, username, accessToken: 'pw-value' });
const field = (where: string, name: string, value: string) => ({ in: where, name, value });
const auth = (value: string) => [field('header', 'Authorization', value)];
const allowHeader = () => true;

describe('credential-placement unit', () => {
  const valid: [number, Parameters<typeof placeCredential>[0], object, Parameters<typeof placeCredential>[1]?][] = [
    [1, { tokenType: 'Bearer', accessToken: 't' }, auth('Bearer t')],
    [2, { accessToken: 't' }, auth('Bearer t')],
    [3, { tokenType: '', accessToken: 't' }, auth('Bearer t')],
    [4, { tokenType: 'bearer', accessToken: 't', method: header() }, auth('Bearer t')],
    [5, { tokenType: 'Basic', userId: 'svc', accessToken: 'pw' }, auth('Basic c3ZjOnB3')],
    [6, key(header()), [field('header', 'X-API-Key', 'k')]],
    [7, key(header('authorization')), [field('header', 'authorization', 'k')]],
    [8, key(query()), [field('query', 'api_key', 'k')]],
    [9, key(cookie()), [field('cookie', 'X-API-KEY', 'k')]],
    [10, key(scheme()), auth('Sentry-Bearer k')],
    [11, key({ ...scheme('Token'), scheme_parameter: 'token' }, 'u+abc123'), auth('Token token=u+abc123')],
    [12, key(header(), 'k', 'keycard-api-key'), [field('header', 'X-API-Key', 'k')]],
    [13, password({ username: header('PLAID-CLIENT-ID'), password: header('PLAID-SECRET') }, 'plaid-client-id'),
      [field('header', 'PLAID-CLIENT-ID', 'plaid-client-id'), field('header', 'PLAID-SECRET', 'pw-value')]],
    [14, password({ username: query('client_id'), password: header('Authorization') }),
      [field('query', 'client_id', 'id'), field('header', 'Authorization', 'pw-value')]],
    [15, key(header('Mcp-Session-Id')), [field('header', 'Mcp-Session-Id', 'k')]],
    [16, key(header('Host')), [field('header', 'Host', 'k')], { allowHeader }],
    [17, key(cookie('k'), "!#$%&'()*+-./09:<=>?@AZ[]^_\x60az{|}~"),
      [field('cookie', 'k', "!#$%&'()*+-./09:<=>?@AZ[]^_\x60az{|}~")]],
  ];

  it.each(valid.map(([row, token, expected, options]) => [row, token, expected, options] as const))(
    'row %i: returns the placement', (_row, token, expected, options) => {
      expect(placeCredential(token, options)).toEqual(expected);
    },
  );

  it('row 5: encodes Basic credentials as padded UTF-8 Base64', () => {
    expect(placeCredential({ tokenType: 'Basic', userId: 'é', accessToken: 'p' })).toEqual(auth('Basic w6k6cA=='));
  });

  const invalid: [
    number, Parameters<typeof placeCredential>[0], CredentialPlacementError['reason'],
    Parameters<typeof placeCredential>[1]?,
  ][] = [
    ...['MAC', ' Bearer '].map((type): [number, ReturnType<typeof key>, 'unsupported_token_type'] =>
      [18, key(null, 'k', type), 'unsupported_token_type']),
    [19, key(null, 'k', 'N_A'), 'unsupported_token_type'],
    [20, key(), 'invalid_method'],
    [21, key('header'), 'invalid_method'],
    [22, key({ in: 'body', name: 'x' }), 'invalid_method'],
    [23, key({ in: 'Header', name: 'x' }), 'invalid_method'],
    [24, key({ ...header(), location: 'header' }), 'invalid_method'],
    [25, key({ name: 'x' }), 'invalid_method'],
    [26, key({ in: 'header' }), 'invalid_method'],
    [27, key({ ...header(), scheme_parameter: 'token' }), 'invalid_method'],
    ...['', 'X API'].map((name): [number, ReturnType<typeof key>, 'invalid_method'] =>
      [28, key(header(name)), 'invalid_method']),
    ...['Host', 'transfer-encoding', 'X-Forwarded-For', 'Sec-Fetch-Mode', 'cookie', 'Content-Type', 'content-encoding', 'Expect']
      .map((name): [number, ReturnType<typeof key>, 'invalid_method'] => [29, key(header(name)), 'invalid_method']),
    [30, key(header('X-Internal-User')), 'invalid_method', { allowHeader: (name) => !name.startsWith('X-Internal-') }],
    [31, key(header('X API')), 'invalid_method', { allowHeader }],
    [32, password({ username: header('Host'), password: query() }), 'invalid_method'],
    [33, key(query('')), 'invalid_method'],
    [34, key(cookie('a=b')), 'invalid_method'],
    [35, key(scheme('Token token')), 'invalid_method'],
    [35, key({ ...scheme('Token'), scheme_parameter: 'a b' }), 'invalid_method'],
    [36, password({ username: header() }), 'invalid_method'],
    [37, password({ username: header(), password: query(), realm: 'x' }), 'invalid_method'],
    [38, password(header()), 'invalid_method'],
    [39, password({ username: header(), password: cookie() }), 'invalid_method'],
    [39, password({ username: header(), password: scheme() }), 'invalid_method'],
    [40, password({ username: header(), password: { ...query(), scheme_parameter: 'x' } }), 'invalid_method'],
    [41, password({ username: header('X-Key'), password: header('x-key') }), 'invalid_method'],
    [42, { ...password(), username: undefined }, 'invalid_credential'],
    [42, password(undefined, ''), 'invalid_credential'],
    [43, { tokenType: 'Basic', accessToken: 'pw' }, 'invalid_credential'],
    [43, { tokenType: 'Basic', userId: 'a:b', accessToken: 'pw' }, 'invalid_credential'],
    [44, key(header(), ''), 'invalid_credential'],
    [45, key(header(), 'a\r\nb'), 'invalid_credential'],
    [45, password(undefined, 'a\0b'), 'invalid_credential'],
    ...['a;b', 'a b', 'a,b', 'a"b', 'a\\b', 'a\tb', 'aéb']
      .map((value): [number, ReturnType<typeof key>, 'invalid_credential'] => [46, key(cookie(), value), 'invalid_credential']),
    ...[' k', 'k ', 'k\t']
      .map((value): [number, ReturnType<typeof key>, 'invalid_credential'] => [47, key(header(), value), 'invalid_credential']),
    [47, key(scheme(), ' k'), 'invalid_credential'],
    [47, password(undefined, 'id '), 'invalid_credential'],
  ];
  it.each(invalid.map(([row, token, reason, options]) => [row, token, reason, options] as const))(
    'row %i: rejects invalid placement', (_row, token, reason, options) => {
      expect(() => placeCredential(token, options)).toThrow(CredentialPlacementError);
      expect(() => placeCredential(token, options)).toThrow(expect.objectContaining({ reason, retryable: false }));
    },
  );

  function recorder(...locations: string[]) {
    const sent: Request[] = [];
    const client = jest.fn<typeof fetch>(async (input) => {
      expect(input).toBeInstanceOf(Request);
      const request = input as Request;
      expect(request.redirect).toBe('manual');
      sent.push(request);
      const location = locations.shift();
      return location ? Response.redirect(location, 302) : new Response('ok');
    });
    return { client, sent };
  }

  it.each([
    [48, key(scheme()), { authorization: 'Bearer old' }, 'Sentry-Bearer k', null],
    [49, key(header()), { authorization: 'Bearer old' }, null, 'k'],
    [50, key(query()), { authorization: 'Bearer old' }, null, null],
    [51, key(header()), { 'x-api-key': 'old' }, null, 'k'],
  ] as const)('row %i: removes authorization and replaces headers', async (row, token, headers, authorization, apiKey) => {
    const { client, sent } = recorder();
    await applyCredential(token, client, origin)(origin, { headers: new Headers(Object.entries(headers)) });
    expect(sent[0].headers.get('authorization')).toBe(authorization);
    expect(sent[0].headers.get('x-api-key')).toBe(apiKey);
    expect(new URL(sent[0].url).search).toBe(row === 50 ? '?api_key=k' : '');
  });

  it.each([
    [52, '?x=1', 'a b&c', '?x=1&api_key=a+b%26c'],
    [53, '?api_key=old&x=1&api_key=old2&y=%2F', 'k', '?x=1&y=%2F&api_key=k'],
    [54, '?api%5Fkey=old&API_KEY=1', 'k', '?API_KEY=1&api_key=k'],
  ])('row %i: replaces query parameters without re-encoding other parameters', async (_row, raw, value, expected) => {
    const { client, sent } = recorder();
    await applyCredential(key(query(), value), client, origin)(origin + '/mcp' + raw);
    expect(sent[0].url).toBe(origin + '/mcp' + expected);
  });

  const cookies: [number, string[], string][] = [
    [55, ['a=1; X-API-KEY=old; b=2'], 'a=1; b=2; X-API-KEY=k'],
    [56, ['x-api-key=1'], 'x-api-key=1; X-API-KEY=k'],
    [57, ['X-API-KEY=a; b=2', 'X-API-KEY=c'], 'b=2; X-API-KEY=k'],
  ];
  it.each(cookies)('row %i: replaces named cookies', async (_row, values, expected) => {
    const { client, sent } = recorder();
    await applyCredential(key(cookie()), client, origin)(origin, { headers: values.map((value) => ['Cookie', value]) });
    expect(sent[0].headers.get('Cookie')).toBe(expected);
  });

  it('row 58: refuses invalid tokens before sending', () => {
    const { client } = recorder();
    expect(() => applyCredential(key(), client, origin)).toThrow(expect.objectContaining({ reason: 'invalid_method' }));
    expect(client).not.toHaveBeenCalled();
  });

  it.each(['http://api.example', 'ftp://api.example', 'api.example', 'https://'])('row 59: refuses origin %s', (invalidOrigin) => {
    const { client } = recorder();
    expect(() => applyCredential(key(header()), client, invalidOrigin)).toThrow(expect.objectContaining({ reason: 'invalid_origin' }));
    expect(client).not.toHaveBeenCalled();
  });

  it.each(['http://localhost:8080', 'http://127.0.0.1', 'http://[::1]:3000'])('row 60: allows loopback %s', async (local) => {
    const { client, sent } = recorder();
    await applyCredential(key(header()), client, local)(local + '/mcp');
    expect(sent[0].headers.get('X-API-Key')).toBe('k');
  });

  it('row 61: treats explicit default ports as equal', async () => {
    const { client, sent } = recorder();
    await applyCredential(key(header()), client, origin + ':443')(origin + '/mcp');
    expect(sent[0].headers.get('X-API-Key')).toBe('k');
  });

  it('row 62: keeps off-origin requests unchanged', async () => {
    const { client, sent } = recorder();
    await applyCredential(key(header()), client, origin)('https://other.example/x', { headers: { Authorization: 'Bearer app' } });
    expect(Object.fromEntries(sent[0].headers)).toEqual({ authorization: 'Bearer app' });
  });

  it('row 63: strips query secrets from transport errors and their causes', async () => {
    const client: typeof fetch = async (input) => {
      const url = (input as Request).url;
      throw Object.assign(new Error(url), { url });
    };
    const error = await applyCredential(key(query(), 'long-secret'), client, origin)(origin).catch((error: unknown) => error);
    expect(error).toBeInstanceOf(TypeError);
    expect(inspect(error)).not.toMatch(/long-secret|api_key/);
    expect(error).not.toHaveProperty('cause');
  });

  it('row 63: strips query secrets from errors reading the body', async () => {
    const client: typeof fetch = async (input) => new Response(new ReadableStream({
      pull(controller) { controller.error(new Error((input as Request).url)); },
    }));
    const response = await applyCredential(key(query(), 'long-secret'), client, origin)(origin);
    await expect(response.text()).rejects.toThrow('Credential placement: HTTP response failed');
  });

  it.each(['https://other.example/mcp', 'http://api.example/mcp', 'https://api.example:8443/mcp'])(
    'row 64: refuses cross-origin redirect to %s', async (location) => {
      const { client } = recorder(location);
      const error = await applyCredential(key(header()), client, origin)(origin).catch((error: unknown) => error);
      expect(error).toMatchObject({ reason: 'redirect_refused' });
      expect(String(error)).toContain(new URL(location).hostname);
      expect(String(error)).not.toContain(location);
      expect(client).toHaveBeenCalledTimes(1);
    },
  );

  it('row 65: omits the redirect query from the error', async () => {
    const { client } = recorder('https://other.example/mcp?api_key=long-secret');
    const error = await applyCredential(key(query(), 'long-secret'), client, origin)(origin).catch((error: unknown) => error);
    expect(error).toMatchObject({ reason: 'redirect_refused' });
    expect(String(error)).not.toMatch(/long-secret|api_key/);
    expect(client).toHaveBeenCalledTimes(1);
  });

  it('row 66: follows a same-origin redirect with the header once', async () => {
    const { client, sent } = recorder(origin + ':443/mcp');
    await applyCredential(key(header()), client, origin)(origin + '/old');
    expect(sent).toHaveLength(2);
    expect(sent[1].headers.get('X-API-Key')).toBe('k');
  });

  it('row 67: places query credentials on a same-origin hop', async () => {
    const { client, sent } = recorder(origin + '/mcp');
    await applyCredential(key(query()), client, origin)(origin + '/old');
    expect(sent[1].url).toBe(origin + '/mcp?api_key=k');
  });

  it('row 68: checks every redirect hop before sending', async () => {
    const { client } = recorder(origin + '/b', 'https://other.example/c');
    const seen: string[][] = [];
    const allowRedirect = (from: URL, to: URL) => {
      seen.push([from.href, to.href]);
      return defaultAllowRedirect(from, to);
    };
    await expect(applyCredential(key(header()), client, origin, { allowRedirect })(origin + '/a'))
      .rejects.toMatchObject({ reason: 'redirect_refused' });
    expect(seen).toEqual([[origin + '/a', origin + '/b'], [origin + '/b', 'https://other.example/c']]);
    expect(client).toHaveBeenCalledTimes(2);
  });

  it('row 69: permits a stricter redirect policy', async () => {
    const { client } = recorder(origin + '/other');
    await expect(applyCredential(key(header()), client, origin, { allowRedirect: () => false })(origin))
      .rejects.toMatchObject({ reason: 'redirect_refused' });
    expect(client).toHaveBeenCalledTimes(1);
  });

  it('row 70: strips placed fields from permitted cross-origin hops', async () => {
    const { client, sent } = recorder('https://other.example/mcp?pw=x');
    await applyCredential(password(), client, origin, { allowRedirect: () => true })(origin, { headers: { 'X-User': 'prior' } });
    expect(sent[0].headers.get('X-User')).toBe('id');
    expect(new URL(sent[0].url).searchParams.get('pw')).toBe('pw-value');
    expect(sent[1].headers.has('X-User')).toBe(false);
    expect(new URL(sent[1].url).searchParams.has('pw')).toBe(false);
  });

  it.each([
    ['https://a.example/x', 'https://a.example:443/y', true],
    ['http://a.example/x', 'http://a.example:80/y', true],
    ['https://a.example/x', 'http://a.example/x', false],
    ['https://a.example/x', 'https://b.example/x', false],
    ['https://a.example/x', 'https://a.example:8443/x', false],
  ])('row 71: compares %s and %s', (from, to, same) => {
    expect(defaultAllowRedirect(from, to)).toBe(same);
  });

  it('row 72: omits credential values from printed token and placement', () => {
    const token = deserializeTokenResponse({
      token_type: 'Keycard-Password', access_token: 'opaque-password', username: 'opaque-username',
      method: password().method,
    });
    const placement = inspect(placeCredential(token));
    expect(inspect(token)).not.toMatch(/opaque-password|opaque-username/);
    expect(placement).not.toMatch(/opaque-password|opaque-username/);
    expect(placement).toContain("in: 'header', name: 'X-User'");
    expect(placement).toContain("in: 'query', name: 'pw'");
  });
});

describe('credential placement token grants', () => {
  const issuer = 'https://zone.example';
  const tokenEndpoint = issuer + '/token';
  let zoneToken: Record<string, unknown>;

  beforeEach(() => {
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input) === tokenEndpoint) return Response.json({ access_token: 'opaque-secret', ...zoneToken });
      expect(String(input)).toBe(issuer + '/.well-known/oauth-authorization-server');
      return Response.json({ issuer, token_endpoint: tokenEndpoint });
    });
  });
  afterEach(() => jest.restoreAllMocks());

  const exchange = () => new TokenExchangeClient(issuer).exchangeToken({
    subjectToken: 'subject', resource: origin + '/mcp',
  });
  const clientCredentials = () => new ClientCredentialsClient(issuer, {
    clientId: 'client', clientSecret: 'secret',
  }).requestToken();

  const grantRows = [
    ['28', '5a', { token_type: 'Keycard-API-Key', method: header() }, { tokenType: 'Keycard-API-Key', method: header() }],
    ['29', '5b', { token_type: 'Keycard-Password', username: 'user', method: password().method },
      { tokenType: 'Keycard-Password', username: 'user', method: password().method }],
    ['30', '5c', { token_type: 'Basic', user_id: 'svc' }, { tokenType: 'Basic', userId: 'svc' }],
  ] as const;
  it.each(grantRows)('token-exchange row %s and client-credentials row %s: preserve wire fields', async (_ex, _cc, wire, result) => {
    zoneToken = wire;
    await expect(exchange()).resolves.toMatchObject(result);
    await expect(clientCredentials()).resolves.toMatchObject(result);
  });
  it('token-exchange row 31: accepts an arbitrary type', async () => {
    zoneToken = { token_type: 'MAC' };
    await expect(exchange()).resolves.toMatchObject({ tokenType: 'MAC' });
  });

  it('token grants preserve a malformed method without validating placement', async () => {
    zoneToken = { token_type: 'Keycard-API-Key', method: 123 };
    await expect(exchange()).resolves.toMatchObject({ method: 123 });
    await expect(clientCredentials()).resolves.toMatchObject({ method: 123 });
  });

  it.each([
    [1, { token_type: 'Keycard-API-Key', method: header() }, { key: 'opaque-secret', user: null, pw: null, auth: null }],
    [2, { token_type: 'Keycard-Password', username: 'svc', method: password().method },
      { key: null, user: 'svc', pw: 'opaque-secret', auth: null }],
    [3, { token_type: 'Bearer' }, { key: null, user: null, pw: null, auth: 'Bearer opaque-secret' }],
    [3, { token_type: 'Basic', user_id: 's' }, { key: null, user: null, pw: null, auth: 'Basic czpvcGFxdWUtc2VjcmV0' }],
  ] as const)('integration row %i: exchanges a token and sends the prescribed credential to echo', async (_row, wire, expected) => {
    zoneToken = wire;
    const token = await exchange();
    expect(token.tokenType).toBe(wire.token_type);
    const echo: typeof fetch = async (input) => {
      const request = input as Request;
      return Response.json({
        key: request.headers.get('x-api-key'), user: request.headers.get('x-user'),
        pw: new URL(request.url).searchParams.get('pw'), auth: request.headers.get('authorization'),
      });
    };
    const response = await applyCredential(token, echo, origin)(origin + '/mcp');
    await expect(response.json()).resolves.toEqual(expected);
  });
});
