import { jest } from '@jest/globals';
import { beginAuthorization, completeAuthorization, refreshAuthorization } from './webApp.js';
import { AuthorizationDeniedError, ConfigurationError, OAuthError, PERMANENT_ERROR_CODES, RefreshGrantError, StateMismatchError } from './errors.js';
import type { ApplicationCredential } from './credentials.js';
import { WebIdentity } from './server/webIdentity.js';
import { WorkloadIdentity } from './server/workloadIdentity.js';
import { ClientSecret } from './server/clientSecret.js';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const ISSUER = 'https://auth.example.com';
const AUTHORIZE_ENDPOINT = `${ISSUER}/authorize`;
const TOKEN_ENDPOINT = `${ISSUER}/token`;
const REDIRECT_URI = 'https://app.example.com/callback';

const METADATA = {
  issuer: ISSUER,
  authorization_endpoint: AUTHORIZE_ENDPOINT,
  token_endpoint: TOKEN_ENDPOINT,
};

type FetchCall = { url: string; init?: RequestInit };

function mockFetch(responder: (url: string, init?: RequestInit) => Response): FetchCall[] {
  const calls: FetchCall[] = [];
  globalThis.fetch = jest.fn(async (input: unknown, init?: unknown) => {
    const url = String(input);
    calls.push({ url, init: init as RequestInit | undefined });
    return responder(url, init as RequestInit | undefined);
  }) as unknown as typeof fetch;
  return calls;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('web-app flow', () => {
  let originalFetch: typeof fetch;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  describe('beginAuthorization', () => {
    it.each([
      { query: '', scopes: ['openid', 'offline_access'], expected: ['openid offline_access'] },
      { query: '?scope=openid%20offline_access', scopes: ['openid'], expected: ['openid'] },
      { query: '', expected: [] },
      { query: '?scope=openid%20offline_access', expected: ['openid offline_access'] },
    ])('row 36: web-app begin sends or preserves scope ($query, $scopes)', async ({ query, scopes, expected }) => {
      const flow = await beginAuthorization(ISSUER, {
        clientId: 'client-123',
        redirectUri: REDIRECT_URI,
        metadata: { ...METADATA, authorization_endpoint: AUTHORIZE_ENDPOINT + query },
        ...(scopes === undefined ? {} : { scopes }),
      });

      expect(new URL(flow.url).searchParams.getAll('scope')).toEqual(expected);
    });

    it('throws ConfigurationError before any request when the metadata has no authorization_endpoint', async () => {
      const calls = mockFetch(() => jsonResponse(200, METADATA));

      await expect(
        beginAuthorization(ISSUER, {
          clientId: 'client-123',
          redirectUri: REDIRECT_URI,
          metadata: { issuer: ISSUER, token_endpoint: TOKEN_ENDPOINT },
        }),
      ).rejects.toThrow(ConfigurationError);
      expect(calls).toHaveLength(0);
    });

    it('discovers the authorization endpoint and returns the flow state', async () => {
      mockFetch(() => jsonResponse(200, METADATA));

      const flow = await beginAuthorization(ISSUER, {
        clientId: 'client-123',
        redirectUri: REDIRECT_URI,
        scopes: ['openid', 'profile'],
      });

      const url = new URL(flow.url);
      expect(`${url.origin}${url.pathname}`).toBe(AUTHORIZE_ENDPOINT);
      expect(url.searchParams.get('response_type')).toBe('code');
      expect(url.searchParams.get('client_id')).toBe('client-123');
      expect(url.searchParams.get('redirect_uri')).toBe(REDIRECT_URI);
      expect(url.searchParams.get('scope')).toBe('openid profile');
      expect(url.searchParams.get('state')).toBe(flow.state);
      expect(url.searchParams.get('code_challenge_method')).toBe('S256');
      expect(flow.codeVerifier).toHaveLength(128);
    });

    it('embeds the challenge derived from the returned verifier', async () => {
      mockFetch(() => jsonResponse(200, METADATA));

      const flow = await beginAuthorization(ISSUER, {
        clientId: 'client-123',
        redirectUri: REDIRECT_URI,
      });

      const digest = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(flow.codeVerifier),
      );
      const expected = Buffer.from(digest).toString('base64url');
      expect(new URL(flow.url).searchParams.get('code_challenge')).toBe(expected);
    });

    it('emits one resource parameter per entry of the resources list', async () => {
      mockFetch(() => jsonResponse(200, METADATA));

      const resources = ['https://api.example.com', 'https://files.example.com'];
      const flow = await beginAuthorization(ISSUER, {
        clientId: 'client-123',
        redirectUri: REDIRECT_URI,
        resources,
      });

      expect(new URL(flow.url).searchParams.getAll('resource')).toEqual(resources);
      expect(flow.resources).toEqual(resources);
    });

    it('carries an empty resources list when begin was called without resources', async () => {
      mockFetch(() => jsonResponse(200, METADATA));

      const flow = await beginAuthorization(ISSUER, {
        clientId: 'client-123',
        redirectUri: REDIRECT_URI,
      });

      expect(flow.resources).toEqual([]);
      expect(new URL(flow.url).searchParams.getAll('resource')).toEqual([]);
    });

    it('row 12: emits one resource parameter per distinct value', async () => {
      mockFetch(() => jsonResponse(200, {
        ...METADATA,
        authorization_endpoint: `${AUTHORIZE_ENDPOINT}?resource=https://old`,
      }));
      const flow = await beginAuthorization(ISSUER, {
        clientId: 'client-123',
        redirectUri: REDIRECT_URI,
        resources: ['a', 'b', 'a'],
      });
      expect(new URL(flow.url).searchParams.getAll('resource')).toEqual(['a', 'b']);
    });

    it('skips discovery when pre-discovered metadata is supplied', async () => {
      const calls = mockFetch(() => jsonResponse(200, METADATA));

      const flow = await beginAuthorization(ISSUER, {
        clientId: 'client-123',
        redirectUri: REDIRECT_URI,
        metadata: METADATA,
      });

      expect(calls).toHaveLength(0);
      expect(flow.url.startsWith(AUTHORIZE_ENDPOINT)).toBe(true);
    });
  });

  describe('completeAuthorization', () => {
    const flowState = {
      state: 'stored-state',
      codeVerifier: 'stored-verifier',
      clientId: 'client-123',
      redirectUri: REDIRECT_URI,
      metadata: METADATA,
    };

    it('throws ConfigurationError before any request when the metadata has no token_endpoint', async () => {
      const calls = mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

      await expect(
        completeAuthorization(ISSUER, {
          ...flowState,
          metadata: { issuer: ISSUER, authorization_endpoint: AUTHORIZE_ENDPOINT },
          callbackParams: { code: 'auth-code', state: 'stored-state' },
        }),
      ).rejects.toThrow(ConfigurationError);
      expect(calls).toHaveLength(0);
    });

    it('exchanges the code with the stored verifier and redirect URI', async () => {
      const calls = mockFetch(() =>
        jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }),
      );

      const token = await completeAuthorization(ISSUER, {
        ...flowState,
        callbackParams: { code: 'auth-code', state: 'stored-state' },
      });

      expect(token.accessToken).toBe('at');
      expect(calls).toHaveLength(1);
      expect(calls[0].url).toBe(TOKEN_ENDPOINT);
      const body = new URLSearchParams(String(calls[0].init?.body));
      expect(body.get('grant_type')).toBe('authorization_code');
      expect(body.get('code')).toBe('auth-code');
      expect(body.get('code_verifier')).toBe('stored-verifier');
      expect(body.get('redirect_uri')).toBe(REDIRECT_URI);
      expect(body.get('client_id')).toBe('client-123');
    });

    it('never sends a resource parameter on the token request', async () => {
      const calls = mockFetch(() =>
        jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }),
      );

      await completeAuthorization(ISSUER, {
        ...flowState,
        callbackParams: { code: 'auth-code', state: 'stored-state' },
      });

      const body = new URLSearchParams(String(calls[0].init?.body));
      expect(body.getAll('resource')).toEqual([]);
      expect(body.has('resource')).toBe(false);
    });

    it('accepts URLSearchParams callback params', async () => {
      mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

      const token = await completeAuthorization(ISSUER, {
        ...flowState,
        callbackParams: new URLSearchParams({ code: 'auth-code', state: 'stored-state' }),
      });

      expect(token.accessToken).toBe('at');
    });

    it('rejects a denied callback before any token request', async () => {
      const calls = mockFetch(() => jsonResponse(200, {}));

      const error = await completeAuthorization(ISSUER, {
        ...flowState,
        callbackParams: {
          error: 'access_denied',
          error_description: 'User denied the request',
          state: 'stored-state',
        },
      }).catch((e: unknown) => e);

      expect(error).toBeInstanceOf(AuthorizationDeniedError);
      expect(error).toMatchObject({
        errorCode: 'access_denied',
        errorDescription: 'User denied the request',
      });
      expect(calls).toHaveLength(0);
    });

    it('rejects a mismatched state before any token request', async () => {
      const calls = mockFetch(() => jsonResponse(200, {}));

      await expect(
        completeAuthorization(ISSUER, {
          ...flowState,
          callbackParams: { code: 'auth-code', state: 'other-state' },
        }),
      ).rejects.toBeInstanceOf(StateMismatchError);
      expect(calls).toHaveLength(0);
    });

    it('rejects a missing state before any token request', async () => {
      const calls = mockFetch(() => jsonResponse(200, {}));

      await expect(
        completeAuthorization(ISSUER, {
          ...flowState,
          callbackParams: { code: 'auth-code' },
        }),
      ).rejects.toBeInstanceOf(StateMismatchError);
      expect(calls).toHaveLength(0);
    });

    it('rejects a callback with no code', async () => {
      const calls = mockFetch(() => jsonResponse(200, {}));

      await expect(
        completeAuthorization(ISSUER, {
          ...flowState,
          callbackParams: { state: 'stored-state' },
        }),
      ).rejects.toMatchObject({ errorCode: 'invalid_request' });
      expect(calls).toHaveLength(0);
    });

    it('surfaces a token endpoint OAuth error', async () => {
      mockFetch(() => jsonResponse(400, { error: 'invalid_grant', error_description: 'expired' }));

      await expect(
        completeAuthorization(ISSUER, {
          ...flowState,
          callbackParams: { code: 'auth-code', state: 'stored-state' },
        }),
      ).rejects.toBeInstanceOf(OAuthError);
    });

    it('authenticates a confidential client with HTTP Basic and no client_id in the body', async () => {
      const calls = mockFetch(() =>
        jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }),
      );

      await completeAuthorization(ISSUER, {
        ...flowState,
        clientSecret: 'shh',
        callbackParams: { code: 'auth-code', state: 'stored-state' },
      });

      const headers = calls[0].init?.headers as Record<string, string>;
      expect(headers['Authorization']).toBe(`Basic ${btoa('client-123:shh')}`);
      expect(new URLSearchParams(String(calls[0].init?.body)).has('client_id')).toBe(false);
    });

    it('discovers the token endpoint when no metadata is supplied', async () => {
      const calls = mockFetch((url) =>
        url.includes('.well-known')
          ? jsonResponse(200, METADATA)
          : jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }),
      );

      await completeAuthorization(ISSUER, {
        state: 'stored-state',
        codeVerifier: 'stored-verifier',
        clientId: 'client-123',
        redirectUri: REDIRECT_URI,
        callbackParams: { code: 'auth-code', state: 'stored-state' },
      });

      expect(calls[0].url).toContain('/.well-known/oauth-authorization-server');
      expect(calls[1].url).toBe(TOKEN_ENDPOINT);
    });

    describe('with a WorkloadIdentity credential', () => {
      const { clientId: _clientId, ...credentialFlowState } = flowState;
      const workload = () => new WorkloadIdentity(async () => 'platform-jwt', { clientId: 'client-123' });

      it('sends the assertion and the credential client_id with no Basic header', async () => {
        const calls = mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

        await completeAuthorization(ISSUER, {
          ...credentialFlowState,
          credential: workload(),
          callbackParams: { code: 'auth-code', state: 'stored-state' },
        });

        expect(calls).toHaveLength(1);
        const headers = calls[0].init?.headers as Record<string, string>;
        expect(headers['Authorization']).toBeUndefined();
        const body = new URLSearchParams(String(calls[0].init?.body));
        expect(body.get('client_assertion')).toBe('platform-jwt');
        expect(body.get('client_assertion_type')).toBe('urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
        expect(body.getAll('client_id')).toEqual(['client-123']);
        expect(body.has('subject_token_type')).toBe(false);
      });

      it('uses the begin client_id on the authorize URL and the credential on the token request', async () => {
        const calls = mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

        const flow = await beginAuthorization(ISSUER, {
          clientId: 'client-123',
          redirectUri: REDIRECT_URI,
          metadata: METADATA,
        });
        const url = new URL(flow.url);
        expect(url.searchParams.get('client_id')).toBe('client-123');
        expect(url.searchParams.has('client_assertion')).toBe(false);

        await completeAuthorization(ISSUER, {
          state: flow.state,
          codeVerifier: flow.codeVerifier,
          redirectUri: REDIRECT_URI,
          metadata: METADATA,
          credential: workload(),
          callbackParams: { code: 'auth-code', state: flow.state },
        });

        const body = new URLSearchParams(String(calls[0].init?.body));
        expect(body.get('client_id')).toBe('client-123');
        expect(body.get('client_assertion')).toBe('platform-jwt');
      });

      it.each([
        { name: 'clientId', extra: { clientId: 'client-123' } },
        { name: 'clientSecret', extra: { clientSecret: 'shh' } },
      ])('throws ConfigurationError before any request with credential and $name', async ({ extra }) => {
        const calls = mockFetch(() => jsonResponse(200, {}));

        await expect(
          completeAuthorization(ISSUER, {
            ...credentialFlowState,
            credential: workload(),
            ...extra,
            callbackParams: { code: 'auth-code', state: 'stored-state' },
          } as Parameters<typeof completeAuthorization>[1]),
        ).rejects.toThrow(ConfigurationError);
        expect(calls).toHaveLength(0);
      });

      it('throws ConfigurationError before any request when the credential has no clientId', async () => {
        const calls = mockFetch(() => jsonResponse(200, {}));

        await expect(
          completeAuthorization(ISSUER, {
            ...credentialFlowState,
            credential: new WorkloadIdentity(async () => 'platform-jwt'),
            callbackParams: { code: 'auth-code', state: 'stored-state' },
          }),
        ).rejects.toThrow(ConfigurationError);
        expect(calls).toHaveLength(0);
      });
    });

    it('authenticates with a ClientSecret credential by HTTP Basic and no client_id in the body', async () => {
      const { clientId: _clientId, ...credentialFlowState } = flowState;
      const calls = mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

      await completeAuthorization(ISSUER, {
        ...credentialFlowState,
        credential: new ClientSecret('client-123', 'shh'),
        callbackParams: { code: 'auth-code', state: 'stored-state' },
      });

      const headers = calls[0].init?.headers as Record<string, string>;
      expect(headers['Authorization']).toBe(`Basic ${btoa('client-123:shh')}`);
      expect(new URLSearchParams(String(calls[0].init?.body)).has('client_id')).toBe(false);
    });
  });

  describe('refreshAuthorization', () => {
    it.each([
      { scopes: ['offline_access'], priorScope: 'openid', expected: ['offline_access'] },
      { scopes: ['openid', 'offline_access'], priorScope: 'offline_access', expected: ['openid offline_access'] },
      { scopes: [], priorScope: 'offline_access', expected: [] },
      { priorScope: 'offline_access', expected: [] },
    ])('row 37: refresh succeeds without inferring an omitted scope ($scopes)', async ({ scopes, priorScope, expected }) => {
      const calls = mockFetch((_url, init) => {
        const body = new URLSearchParams(String(init?.body));
        return body.get('grant_type') === 'authorization_code'
          ? jsonResponse(200, { access_token: 'at', refresh_token: 'rt', scope: priorScope })
          : jsonResponse(200, { access_token: 'renewed', refresh_token: 'rotated' });
      });
      const grant = await completeAuthorization(ISSUER, {
        metadata: METADATA,
        clientId: 'client-123',
        redirectUri: REDIRECT_URI,
        codeVerifier: 'verifier',
        state: 'stored-state',
        callbackParams: { code: 'auth-code', state: 'stored-state' },
      });
      expect(grant.scope).toEqual([priorScope]);

      const result = await refreshAuthorization(ISSUER, {
        metadata: METADATA,
        clientId: 'client-123',
        refreshToken: grant.refreshToken!,
        ...(scopes === undefined ? {} : { scopes }),
      });

      expect(calls).toHaveLength(2);
      const body = new URLSearchParams(String(calls[1].init?.body));
      expect(body.get('grant_type')).toBe('refresh_token');
      expect(body.getAll('scope')).toEqual(expected);
      expect(result.accessToken).toBe('renewed');
      expect(result.refreshToken).toBe('rotated');
      expect(result.scope).toBeUndefined();
    });

    it('posts grant_type=refresh_token and returns the rotated pair', async () => {
      const calls = mockFetch(() =>
        jsonResponse(200, {
          access_token: 'at-2',
          token_type: 'Bearer',
          expires_in: 3600,
          refresh_token: 'rt-2',
          scope: 'openid',
        }),
      );

      const token = await refreshAuthorization(ISSUER, {
        metadata: METADATA,
        refreshToken: 'rt-1',
        clientId: 'client-123',
        resources: ['https://api.example.com', 'https://files.example.com'],
        scopes: ['openid'],
      });

      expect(calls).toHaveLength(1);
      expect(calls[0].url).toBe(TOKEN_ENDPOINT);
      expect(calls[0].init?.method).toBe('POST');
      const body = new URLSearchParams(String(calls[0].init?.body));
      expect(body.get('grant_type')).toBe('refresh_token');
      expect(body.get('refresh_token')).toBe('rt-1');
      expect(body.get('scope')).toBe('openid');
      expect(body.getAll('resource')).toEqual(['https://api.example.com', 'https://files.example.com']);
      expect(token.accessToken).toBe('at-2');
      expect(token.refreshToken).toBe('rt-2');
      expect(token.expiresIn).toBe(3600);
    });

    it('authenticates a public client with client_id in the body and no secret', async () => {
      const calls = mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

      await refreshAuthorization(ISSUER, {
        metadata: METADATA,
        refreshToken: 'rt-1',
        clientId: 'client-123',
      });

      const headers = calls[0].init?.headers as Record<string, string>;
      expect(headers['Authorization']).toBeUndefined();
      const body = new URLSearchParams(String(calls[0].init?.body));
      expect(body.get('client_id')).toBe('client-123');
      expect(body.has('client_secret')).toBe(false);
      expect(body.has('resource')).toBe(false);
      expect(body.has('scope')).toBe(false);
    });

    it('authenticates a confidential client with HTTP Basic', async () => {
      const calls = mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

      await refreshAuthorization(ISSUER, {
        metadata: METADATA,
        refreshToken: 'rt-1',
        clientId: 'client-123',
        clientSecret: 'shh',
      });

      const headers = calls[0].init?.headers as Record<string, string>;
      expect(headers['Authorization']).toBe(`Basic ${btoa('client-123:shh')}`);
      const body = new URLSearchParams(String(calls[0].init?.body));
      expect(body.has('client_id')).toBe(false);
      expect(body.has('client_secret')).toBe(false);
    });

    it('row 15: maps invalid_grant to a non-retryable RefreshGrantError', async () => {
      mockFetch(() =>
        jsonResponse(400, { error: 'invalid_grant', error_description: 'refresh token revoked' }),
      );

      const failure = await refreshAuthorization(ISSUER, {
        metadata: METADATA,
        refreshToken: 'rt-1',
        clientId: 'client-123',
      }).catch((e: unknown) => e);

      expect(failure).toBeInstanceOf(RefreshGrantError);
      expect(failure).toBeInstanceOf(OAuthError);
      const error = failure as RefreshGrantError;
      expect(error.errorCode).toBe('invalid_grant');
      expect(error.message).toBe('refresh token revoked');
      expect(error.retryable).toBe(false);
      expect(error.status).toBe(400);
    });

    it('maps a 5xx to a retryable RefreshGrantError', async () => {
      mockFetch(() => new Response('upstream down', { status: 503 }));

      const failure = await refreshAuthorization(ISSUER, {
        metadata: METADATA,
        refreshToken: 'rt-1',
        clientId: 'client-123',
      }).catch((e: unknown) => e);

      expect(failure).toBeInstanceOf(RefreshGrantError);
      const error = failure as RefreshGrantError;
      expect(error.errorCode).toBe('invalid_response');
      expect(error.retryable).toBe(true);
      expect(error.status).toBe(503);
    });

    it('maps a transport failure to a retryable RefreshGrantError', async () => {
      globalThis.fetch = jest.fn(async () => {
        throw new TypeError('fetch failed');
      }) as unknown as typeof fetch;

      const failure = await refreshAuthorization(ISSUER, {
        metadata: METADATA,
        refreshToken: 'rt-1',
        clientId: 'client-123',
      }).catch((e: unknown) => e);

      expect(failure).toBeInstanceOf(RefreshGrantError);
      const error = failure as RefreshGrantError;
      expect(error.retryable).toBe(true);
      expect(error.cause).toBeInstanceOf(TypeError);
    });

    it('maps a non-JSON success body to a non-retryable RefreshGrantError', async () => {
      mockFetch(() =>
        new Response('<html>not json</html>', { status: 200, headers: { 'content-type': 'text/html' } }),
      );

      let failure: unknown;
      try {
        await refreshAuthorization(ISSUER, {
          metadata: METADATA,
          refreshToken: 'rt-1',
          clientId: 'client-123',
        });
      } catch (e) {
        failure = e;
      }

      expect(failure).toBeInstanceOf(RefreshGrantError);
      const error = failure as RefreshGrantError;
      expect(error.errorCode).toBe('invalid_response');
      expect(error.retryable).toBe(false);
      expect(error.status).toBe(200);
    });

    // The status decides before the error code: a 429 or 5xx is retryable
    // even with a code in PERMANENT_ERROR_CODES, and a 4xx is not.
    it.each([
      { status: 400, code: 'invalid_grant', retryable: false },
      ...PERMANENT_ERROR_CODES.map((code) => ({ status: 400, code, retryable: false })),
      { status: 503, code: 'temporarily_unavailable', retryable: true },
      ...PERMANENT_ERROR_CODES.map((code) => ({ status: 503, code, retryable: true })),
      ...PERMANENT_ERROR_CODES.map((code) => ({ status: 429, code, retryable: true })),
    ])('classifies $code on HTTP $status as retryable $retryable', async ({ status, code, retryable }) => {
      mockFetch(() => jsonResponse(status, { error: code }));

      const failure = await refreshAuthorization(ISSUER, {
        metadata: METADATA,
        refreshToken: 'rt-1',
        clientId: 'client-123',
      }).catch((e: unknown) => e);

      expect(failure).toBeInstanceOf(RefreshGrantError);
      expect(failure).toMatchObject({ errorCode: code, retryable, status });
    });

    describe('with a credential', () => {
      const credential = (): ApplicationCredential => ({
        getAuth: () => null,
        prepareTokenExchangeRequest: async () => ({ subjectToken: 'unused' }),
        clientAuthentication: jest.fn(async (_issuer: string, endpoint: string) => ({
          headers: { 'X-Client-Auth': `header-for:${endpoint}` },
          form: {
            client_assertion: `assertion-for:${endpoint}`,
            client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          },
        })),
      });

      it('sends the credential headers and form fields with one resource', async () => {
        const cred = credential();
        const calls = mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

        await refreshAuthorization(ISSUER, {
          metadata: METADATA,
          refreshToken: 'rt-1',
          credential: cred,
          resources: ['https://api.example.com'],
        });

        expect(calls).toHaveLength(1);
        expect(calls[0].init?.headers).toEqual({
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Client-Auth': `header-for:${TOKEN_ENDPOINT}`,
        });
        expect([...new URLSearchParams(String(calls[0].init?.body)).entries()]).toEqual([
          ['grant_type', 'refresh_token'],
          ['refresh_token', 'rt-1'],
          ['resource', 'https://api.example.com'],
          ['client_assertion', `assertion-for:${TOKEN_ENDPOINT}`],
          ['client_assertion_type', 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'],
        ]);
        expect(cred.clientAuthentication).toHaveBeenCalledWith(ISSUER, TOKEN_ENDPOINT);
      });

      it.each([
        { name: 'credential together with clientId', options: { credential: credential(), clientId: 'client-123' } },
        { name: 'credential together with clientSecret', options: { credential: credential(), clientSecret: 'shh' } },
        { name: 'credential together with an empty clientId', options: { credential: credential(), clientId: '' } },
        { name: 'an empty clientId', options: { clientId: '' } },
        { name: 'neither credential nor clientId', options: {} },
        {
          name: 'a credential without clientAuthentication',
          options: {
            credential: {
              getAuth: () => null,
              prepareTokenExchangeRequest: async () => ({ subjectToken: 'unused' }),
            },
          },
        },
        {
          name: 'a WebIdentity without clientId',
          options: { credential: new WebIdentity({ storageDir: join(tmpdir(), 'refresh-unused-keys') }) },
        },
        {
          name: 'a WorkloadIdentity without clientId',
          options: { credential: new WorkloadIdentity(async () => 'platform-jwt') },
        },
      ])('$name throws ConfigurationError before any request', async ({ options }) => {
        const calls = mockFetch(() => jsonResponse(200, METADATA));

        await expect(
          refreshAuthorization(ISSUER, { refreshToken: 'rt-1', ...options }),
        ).rejects.toThrow(ConfigurationError);
        expect(calls).toHaveLength(0);
      });
    });

    describe('with an explicit issuer and pre-discovered metadata', () => {
      const credential = () => ({
        getAuth: () => null,
        prepareTokenExchangeRequest: async () => ({ subjectToken: 'unused' }),
        clientAuthentication: jest.fn(async (_issuer: string, _endpoint: string) => ({ headers: {}, form: {} })),
      });

      it.each([
        { issuer: `${ISSUER}/`, metadataIssuer: ISSUER },
        { issuer: ISSUER, metadataIssuer: `${ISSUER}/` },
      ])('issuer $issuer with metadata issuer $metadataIssuer authenticates with the explicit issuer unchanged', async ({ issuer, metadataIssuer }) => {
        const cred = credential();
        const calls = mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

        await refreshAuthorization(issuer, {
          metadata: { ...METADATA, issuer: metadataIssuer },
          refreshToken: 'rt-1',
          credential: cred,
        });

        expect(cred.clientAuthentication.mock.calls).toEqual([[issuer, TOKEN_ENDPOINT]]);
        expect(calls.map((c) => c.url)).toEqual([TOKEN_ENDPOINT]);
      });

      it('metadata for another zone throws ConfigurationError before client authentication or any request', async () => {
        const cred = credential();
        const calls = mockFetch(() => jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }));

        const failure = refreshAuthorization(ISSUER, {
          metadata: { ...METADATA, issuer: 'https://other.example.com' },
          refreshToken: 'rt-1',
          credential: cred,
        });

        await expect(failure).rejects.toThrow(ConfigurationError);
        await expect(failure).rejects.toThrow(
          `refreshAuthorization: issuer "${ISSUER}" does not match the metadata issuer "https://other.example.com"`,
        );
        expect(cred.clientAuthentication).not.toHaveBeenCalled();
        expect(calls).toHaveLength(0);
      });
    });

    it('discovers the token endpoint when no metadata is supplied', async () => {
      const calls = mockFetch((url) =>
        url.includes('.well-known')
          ? jsonResponse(200, METADATA)
          : jsonResponse(200, { access_token: 'at', token_type: 'Bearer' }),
      );

      await refreshAuthorization(ISSUER, { refreshToken: 'rt-1', clientId: 'client-123' });

      expect(calls[0].url).toContain('/.well-known/oauth-authorization-server');
      expect(calls[1].url).toBe(TOKEN_ENDPOINT);
    });
  });
});
