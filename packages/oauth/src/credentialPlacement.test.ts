import { inspect } from 'node:util';
import {
  defaultAllowHeader,
  defaultAllowRedirect,
  placementTokenType,
  requireBearerToken,
  tokenPresentation,
  type TokenPresentation,
  type TokenPresentationOptions,
} from './credentialPlacement.js';
import { CredentialPlacementError, type CredentialPlacementReason } from './errors.js';
import { deserializeTokenResponse, type TokenResponse } from './tokenExchange.js';
import { basicAuth } from '../test/authHeaders.js';

// The rows of the Credential Placement spec, specs/oauth-client/credential-placement.md
// in keycard-sdk-spec. A case for a spec row starts its title with the row.

const allowAll: TokenPresentationOptions = { allowHeader: () => true };

function apiKey(method: unknown, accessToken = 'k'): TokenResponse {
  return { accessToken, tokenType: 'Keycard-API-Key', method };
}

function password(method: unknown, username = 'plaid-client-id', accessToken = 'plaid-secret'): TokenResponse {
  return { accessToken, tokenType: 'Keycard-Password', username, method };
}

/**
 * The presentation with header names lowercased, since header names compare
 * without regard to case. Fails on two header names that differ only in case.
 */
function normalized(p: TokenPresentation) {
  const names = Object.keys(p.headers).map((k) => k.toLowerCase());
  expect(new Set(names).size).toBe(names.length);
  return {
    headers: Object.fromEntries(Object.entries(p.headers).map(([k, v]) => [k.toLowerCase(), v])),
    query: { ...p.query },
    cookies: { ...p.cookies },
  };
}

describe('tokenPresentation', () => {
  type Expected = { headers?: Record<string, string>; query?: Record<string, string>; cookies?: Record<string, string> };
  const placements: [string, TokenResponse, Expected, TokenPresentationOptions?][] = [
    ['row 1: Bearer', { accessToken: 't', tokenType: 'Bearer' }, { headers: { authorization: 'Bearer t' } }],
    ['row 2: no token_type', { accessToken: 't' } as TokenResponse, { headers: { authorization: 'Bearer t' } }],
    ['row 3: empty token_type', { accessToken: 't', tokenType: '' }, { headers: { authorization: 'Bearer t' } }],
    [
      'row 4: lowercase bearer ignores method',
      { accessToken: 't', tokenType: 'bearer', method: { in: 'header', name: 'X-API-Key' } },
      { headers: { authorization: 'Bearer t' } },
    ],
    ['row 5: Basic', { accessToken: 'pw', tokenType: 'Basic', userId: 'svc' }, { headers: { authorization: basicAuth('svc', 'pw') } }],
    // RFC 7617 section 2: base64 over the UTF-8 bytes.
    [
      'Basic with non-ASCII user_id and password',
      { accessToken: 'pässwörd', tokenType: 'Basic', userId: 'josé' },
      { headers: { authorization: basicAuth('josé', 'pässwörd') } },
    ],
    ['row 6: API key in a header', apiKey({ in: 'header', name: 'X-API-Key' }), { headers: { 'x-api-key': 'k' } }],
    ['row 7: API key in Authorization', apiKey({ in: 'header', name: 'authorization' }), { headers: { authorization: 'k' } }],
    ['row 8: API key in the query', apiKey({ in: 'query', name: 'api_key' }), { query: { api_key: 'k' } }],
    ['row 9: API key in a cookie', apiKey({ in: 'cookie', name: 'X-API-KEY' }), { cookies: { 'X-API-KEY': 'k' } }],
    ['row 10: API key in a scheme', apiKey({ in: 'scheme', name: 'Sentry-Bearer' }), { headers: { authorization: 'Sentry-Bearer k' } }],
    [
      'row 11: API key in a scheme parameter',
      apiKey({ in: 'scheme', name: 'Token', scheme_parameter: 'token' }, 'u+abc123'),
      { headers: { authorization: 'Token token=u+abc123' } },
    ],
    [
      'row 12: token type without regard to case',
      { accessToken: 'k', tokenType: 'keycard-api-key', method: { in: 'header', name: 'X-API-Key' } },
      { headers: { 'x-api-key': 'k' } },
    ],
    [
      'row 13: password in two headers',
      password({ username: { in: 'header', name: 'PLAID-CLIENT-ID' }, password: { in: 'header', name: 'PLAID-SECRET' } }),
      { headers: { 'plaid-client-id': 'plaid-client-id', 'plaid-secret': 'plaid-secret' } },
    ],
    [
      'row 14: password with username in the query',
      password({ username: { in: 'query', name: 'client_id' }, password: { in: 'header', name: 'Authorization' } }),
      { query: { client_id: 'plaid-client-id' }, headers: { authorization: 'plaid-secret' } },
    ],
    [
      'row 14a: password with both in the query',
      password({ username: { in: 'query', name: 'client_id' }, password: { in: 'query', name: 'secret' } }),
      { query: { client_id: 'plaid-client-id', secret: 'plaid-secret' } },
    ],
    ['row 15: Mcp-Session-Id is allowed by default', apiKey({ in: 'header', name: 'Mcp-Session-Id' }), { headers: { 'mcp-session-id': 'k' } }],
    ['row 16: allowHeader can allow Host', apiKey({ in: 'header', name: 'Host' }), { headers: { host: 'k' } }, allowAll],
    [
      'row 17: every cookie-octet',
      apiKey({ in: 'cookie', name: 'k' }, "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~"),
      { cookies: { k: "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~" } },
    ],
  ];

  // Every row has four entries: Jest passes `done` as a parameter past the end of a shorter row.
  it.each(placements.map(([n, t, e, o]) => [n, t, e, o] as const))('%s', (_name, token, expected, options) => {
    expect(normalized(tokenPresentation(token, options))).toStrictEqual({
      headers: expected.headers ?? {},
      query: expected.query ?? {},
      cookies: expected.cookies ?? {},
    });
  });

  it('keeps a name such as __proto__ as an own entry', () => {
    const p = tokenPresentation(apiKey({ in: 'query', name: '__proto__' }));
    expect(Object.keys(p.query)).toStrictEqual(['__proto__']);
    expect(Object.getPrototypeOf(p.query)).toBe(Object.prototype);
  });

  const SECRET = 'S3cr3t-value';
  const refusals: [string, TokenResponse, CredentialPlacementReason, TokenPresentationOptions?][] = [
    ['row 18: MAC', { accessToken: SECRET, tokenType: 'MAC' }, 'unsupported_token_type'],
    ['row 18: " Bearer "', { accessToken: SECRET, tokenType: ' Bearer ' }, 'unsupported_token_type'],
    ['row 19: N_A', { accessToken: SECRET, tokenType: 'N_A' }, 'unsupported_token_type'],
    ['a type that folds to a known one only outside ASCII', { accessToken: SECRET, tokenType: 'Keycard-API-Key', method: { in: 'header', name: 'X' } }, 'unsupported_token_type'],
    ...[7, {}, true].map((tokenType): [string, TokenResponse, CredentialPlacementReason] => [
      `token_type ${JSON.stringify(tokenType)}, not a string`,
      { accessToken: SECRET, tokenType } as unknown as TokenResponse,
      'unsupported_token_type',
    ]),
    ['row 20: API key without method', apiKey(undefined, SECRET), 'invalid_method'],
    ['row 21: method is a string', apiKey('header', SECRET), 'invalid_method'],
    ['method is an array', apiKey([{ in: 'header', name: 'X' }], SECRET), 'invalid_method'],
    ['row 22: in body', apiKey({ in: 'body', name: 'X' }, SECRET), 'invalid_method'],
    ['row 23: in Header', apiKey({ in: 'Header', name: 'X' }, SECRET), 'invalid_method'],
    ['row 24: an extra member', apiKey({ in: 'header', name: 'X', location: 'y' }, SECRET), 'invalid_method'],
    ['row 25: no in', apiKey({ name: 'X' }, SECRET), 'invalid_method'],
    ['row 26: no name', apiKey({ in: 'header' }, SECRET), 'invalid_method'],
    ['name is not a string', apiKey({ in: 'header', name: 7 }, SECRET), 'invalid_method'],
    ['row 27: scheme_parameter on a header', apiKey({ in: 'header', name: 'X-API-Key', scheme_parameter: 'token' }, SECRET), 'invalid_method'],
    ['row 28: empty header name', apiKey({ in: 'header', name: '' }, SECRET), 'invalid_method'],
    ['row 28: header name with a space', apiKey({ in: 'header', name: 'X API' }, SECRET), 'invalid_method'],
    ...['Host', 'transfer-encoding', 'X-Forwarded-For', 'Sec-Fetch-Mode', 'cookie', 'Content-Type', 'content-encoding', 'Expect'].map(
      (name): [string, TokenResponse, CredentialPlacementReason] => [`row 29: default refuses ${name}`, apiKey({ in: 'header', name }, SECRET), 'invalid_method'],
    ),
    [
      'row 30: a stricter allowHeader',
      apiKey({ in: 'header', name: 'X-Internal-User' }, SECRET),
      'invalid_method',
      { allowHeader: (name) => defaultAllowHeader(name) && !name.startsWith('X-Internal-') },
    ],
    ['row 31: allowHeader does not lift the token check', apiKey({ in: 'header', name: 'X API' }, SECRET), 'invalid_method', allowAll],
    [
      'row 32: password username in Host',
      password({ username: { in: 'header', name: 'Host' }, password: { in: 'header', name: 'X-Secret' } }, 'u', SECRET),
      'invalid_method',
    ],
    ['row 33: empty query name', apiKey({ in: 'query', name: '' }, SECRET), 'invalid_method'],
    ['row 34: cookie name a=b', apiKey({ in: 'cookie', name: 'a=b' }, SECRET), 'invalid_method'],
    ['row 35: scheme name with a space', apiKey({ in: 'scheme', name: 'Token token' }, SECRET), 'invalid_method'],
    ['row 35: scheme_parameter with a space', apiKey({ in: 'scheme', name: 'Token', scheme_parameter: 'a b' }, SECRET), 'invalid_method'],
    ['row 36: password without password', password({ username: { in: 'header', name: 'X-User' } }, 'u', SECRET), 'invalid_method'],
    [
      'row 37: password with a third member',
      password(
        { username: { in: 'header', name: 'X-User' }, password: { in: 'header', name: 'X-Secret' }, realm: { in: 'header', name: 'X-Realm' } },
        'u',
        SECRET,
      ),
      'invalid_method',
    ],
    ['row 38: password in the API-key shape', password({ in: 'header', name: 'X-Secret' }, 'u', SECRET), 'invalid_method'],
    [
      'password entry in the query with an empty name',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'query', name: '' } }, 'u', SECRET),
      'invalid_method',
    ],
    ['access_token that is not a string', { accessToken: 7 as unknown as string, tokenType: 'Bearer' }, 'invalid_credential'],
    ['user_id that is not a string', { accessToken: SECRET, tokenType: 'Basic', userId: 7 as unknown as string }, 'invalid_credential'],
    [
      'username that is not a string',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'header', name: 'X-Secret' } }, 7 as unknown as string, SECRET),
      'invalid_credential',
    ],
    [
      'row 39: password entry in a cookie',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'cookie', name: 'pw' } }, 'u', SECRET),
      'invalid_method',
    ],
    [
      'row 39: password entry in a scheme',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'scheme', name: 'Token' } }, 'u', SECRET),
      'invalid_method',
    ],
    [
      'row 40: password entry with scheme_parameter',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'header', name: 'X-Secret', scheme_parameter: 'p' } }, 'u', SECRET),
      'invalid_method',
    ],
    [
      'row 41: password entries with the same in and name',
      password({ username: { in: 'header', name: 'X-Key' }, password: { in: 'header', name: 'x-key' } }, 'u', SECRET),
      'invalid_method',
    ],
    [
      'row 42: password without username',
      {
        accessToken: SECRET,
        tokenType: 'Keycard-Password',
        method: { username: { in: 'header', name: 'X-User' }, password: { in: 'header', name: 'X-Secret' } },
      },
      'invalid_credential',
    ],
    [
      'row 42: password with an empty username',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'header', name: 'X-Secret' } }, '', SECRET),
      'invalid_credential',
    ],
    ['row 43: Basic without user_id', { accessToken: SECRET, tokenType: 'Basic' }, 'invalid_credential'],
    ['row 43: Basic with an empty user_id', { accessToken: SECRET, tokenType: 'Basic', userId: '' }, 'invalid_credential'],
    ['row 43: Basic with a colon in user_id', { accessToken: SECRET, tokenType: 'Basic', userId: 'a:b' }, 'invalid_credential'],
    ['row 44: empty key', apiKey({ in: 'header', name: 'X-API-Key' }, ''), 'invalid_credential'],
    ['empty Bearer token', { accessToken: '', tokenType: 'Bearer' }, 'invalid_credential'],
    ['empty Basic password', { accessToken: '', tokenType: 'Basic', userId: 'svc' }, 'invalid_credential'],
    ['empty key in the query', apiKey({ in: 'query', name: 'api_key' }, ''), 'invalid_credential'],
    ['empty key in a cookie', apiKey({ in: 'cookie', name: 'c' }, ''), 'invalid_credential'],
    ['empty key in a scheme', apiKey({ in: 'scheme', name: 'Token' }, ''), 'invalid_credential'],
    [
      'empty password in a header',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'header', name: 'X-Secret' } }, 'u', ''),
      'invalid_credential',
    ],
    [
      'empty password in the query',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'query', name: 'pw' } }, 'u', ''),
      'invalid_credential',
    ],
    ['row 45: key with CR LF', apiKey({ in: 'header', name: 'X-API-Key' }, `${SECRET}\r\nX: y`), 'invalid_credential'],
    [
      'row 45: header username with a NUL',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'query', name: 'pw' } }, `${SECRET}\0`, 'p'),
      'invalid_credential',
    ],
    ...['a;b', 'a b', 'a,b', 'a"b', 'a\\b', 'a\tb', 'aéb'].map(
      (key): [string, TokenResponse, CredentialPlacementReason] => [
        `row 46: cookie key ${JSON.stringify(key)}`,
        apiKey({ in: 'cookie', name: 'c' }, `${SECRET}${key}`),
        'invalid_credential',
      ],
    ),
    ...[` ${SECRET}`, `${SECRET} `, `${SECRET}\t`].map(
      (key): [string, TokenResponse, CredentialPlacementReason] => [
        `row 47: header key ${JSON.stringify(key)}`,
        apiKey({ in: 'header', name: 'X-API-Key' }, key),
        'invalid_credential',
      ],
    ),
    ['row 47: scheme key with a leading space', apiKey({ in: 'scheme', name: 'Token' }, ` ${SECRET}`), 'invalid_credential'],
    [
      'row 47: header username with a trailing space',
      password({ username: { in: 'header', name: 'X-User' }, password: { in: 'query', name: 'pw' } }, `${SECRET} `, 'p'),
      'invalid_credential',
    ],
  ];

  it.each(refusals.map(([n, t, r, o]) => [n, t, r, o] as const))('refuses %s', (_name, token, reason, options) => {
    let error: unknown;
    try {
      tokenPresentation(token, options);
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(CredentialPlacementError);
    const placementError = error as CredentialPlacementError;
    expect(placementError.reason).toBe(reason);
    expect(placementError.retryable).toBe(false);
    expect(placementError.message).not.toContain(SECRET);
    if (typeof token?.userId === 'string' && token.userId.length > 0) {
      expect(placementError.message).not.toContain(token.userId);
    }
  });

  it('refuses a missing token response', () => {
    expect(() => tokenPresentation(undefined as unknown as TokenResponse)).toThrow(
      expect.objectContaining({ reason: 'invalid_credential' }),
    );
  });
});

describe('defaultAllowRedirect', () => {
  it.each([
    ['https://a.example/x', 'https://a.example:443/y', true],
    ['http://a.example/x', 'http://a.example:80/y', true],
    ['https://a.example/x', 'http://a.example/x', false],
    ['https://a.example/x', 'https://b.example/x', false],
    ['https://a.example/x', 'https://a.example:8443/x', false],
  ])('row 48: %s to %s is %s', (from, to, expected) => {
    expect(defaultAllowRedirect(from, to)).toBe(expected);
    expect(defaultAllowRedirect(new URL(from), new URL(to))).toBe(expected);
  });

  it.each([
    ['https://A.EXAMPLE/x', 'https://a.example/y', true],
    ['urn:example:a', 'urn:example:a', false],
  ])('%s to %s is %s', (from, to, expected) => {
    expect(defaultAllowRedirect(from, to)).toBe(expected);
    expect(defaultAllowRedirect(new URL(from), new URL(to))).toBe(expected);
  });
});

describe('printed forms', () => {
  it('row 49: shows names and leaves out the username and password', () => {
    const response = deserializeTokenResponse({
      access_token: 'plaid-secret',
      token_type: 'Keycard-Password',
      username: 'plaid-client-id',
      user_id: 'basic-user-id',
      refresh_token: 'refresh-secret',
      id_token: 'id-secret',
      method: { username: { in: 'header', name: 'PLAID-CLIENT-ID' }, password: { in: 'query', name: 'secret' } },
    });
    const presentation = tokenPresentation(response);

    const printedResponse = inspect(response, { breakLength: Infinity, depth: Infinity });
    const printedPresentation = inspect(presentation, { breakLength: Infinity });
    for (const secret of ['plaid-secret', 'plaid-client-id', 'basic-user-id', 'refresh-secret', 'id-secret']) {
      expect(printedResponse).not.toContain(secret);
      expect(printedPresentation).not.toContain(secret);
    }
    expect(printedResponse).toContain('PLAID-CLIENT-ID');
    expect(printedPresentation).toBe("TokenPresentation { headers: [ 'PLAID-CLIENT-ID' ], query: [ 'secret' ], cookies: [] }");
  });
});

describe('placementTokenType', () => {
  it.each([
    [undefined, 'Bearer'],
    ['', 'Bearer'],
    ['BEARER', 'Bearer'],
    ['basic', 'Basic'],
    ['KEYCARD-PASSWORD', 'Keycard-Password'],
    ['MAC', 'MAC'],
  ])('%s is %s', (input, expected) => {
    expect(placementTokenType(input)).toBe(expected);
  });
});

describe('requireBearerToken', () => {
  it.each(['Bearer', 'bearer', ''])('accepts %j', (tokenType) => {
    expect(() => requireBearerToken({ accessToken: 't', tokenType })).not.toThrow();
  });

  it.each(['Basic', 'Keycard-API-Key', 'Keycard-Password', 'MAC'])('refuses %s with unsupported_token_type', (tokenType) => {
    expect(() => requireBearerToken({ accessToken: 't', tokenType })).toThrow(
      expect.objectContaining({ name: 'CredentialPlacementError', reason: 'unsupported_token_type', tokenType }),
    );
  });

  it.each([7, {}, true])('refuses the non-string token_type %j with unsupported_token_type', (tokenType) => {
    expect(() => requireBearerToken({ accessToken: 't', tokenType } as unknown as TokenResponse)).toThrow(
      expect.objectContaining({ name: 'CredentialPlacementError', reason: 'unsupported_token_type', tokenType: '' }),
    );
  });
});
