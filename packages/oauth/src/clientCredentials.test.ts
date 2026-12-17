import { jest } from '@jest/globals';
import { ClientCredentialsClient, type ClientCredentialsRequest } from './clientCredentials.js';
import type { ApplicationCredential } from './credentials.js';
import { ConfigurationError, OAuthError } from './errors.js';
import { ClientSecret } from './server/clientSecret.js';
import { WorkloadIdentity } from './server/workloadIdentity.js';

const ISSUER = 'https://auth.example.com';
const TOKEN_ENDPOINT = 'https://auth.example.com/token';

type FetchInput = Parameters<typeof fetch>[0];
type FetchInit = Parameters<typeof fetch>[1];

function mockMetadataResponse(): Response {
  return new Response(
    JSON.stringify({
      issuer: ISSUER,
      token_endpoint: TOKEN_ENDPOINT,
    }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );
}

function mockTokenResponse(): Response {
  return new Response(
    JSON.stringify({
      access_token: 'issued-token',
      token_type: 'Bearer',
      expires_in: 3600,
      scope: 'read write',
    }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );
}

/** A token endpoint that never answers: settles only when the request is aborted. */
function hangUntilAborted(init?: FetchInit): Promise<Response> {
  return new Promise((_, reject) => {
    init?.signal?.addEventListener('abort', () => reject(init.signal!.reason));
  });
}

describe('ClientCredentialsClient.requestToken', () => {
  let originalFetch: typeof fetch;
  let fetchMock: jest.Mock;
  let tokenResponseFactory: () => Response;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
    tokenResponseFactory = mockTokenResponse;
    fetchMock = jest.fn(async (input: FetchInput, init?: FetchInit) => {
      const url = typeof input === 'string' ? input : (input as URL | Request).toString();
      if (url.includes('/.well-known/oauth-authorization-server')) {
        return mockMetadataResponse();
      }
      if (url === TOKEN_ENDPOINT) {
        return tokenResponseFactory();
      }
      throw new Error(`unexpected fetch: ${url}`);
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  const PASSWORD_METHOD = { username: { in: 'header', name: 'X-User' }, password: { in: 'query', name: 'pw' } };
  it.each([
    ['Keycard-API-Key', { token_type: 'Keycard-API-Key', method: { in: 'header', name: 'X-API-Key' } },
      { tokenType: 'Keycard-API-Key', method: { in: 'header', name: 'X-API-Key' } }],
    ['Keycard-Password', { token_type: 'Keycard-Password', username: 'user', method: PASSWORD_METHOD },
      { tokenType: 'Keycard-Password', username: 'user', method: PASSWORD_METHOD }],
    ['Basic', { token_type: 'Basic', user_id: 'svc' }, { tokenType: 'Basic', userId: 'svc' }],
  ])('%s: keeps token_type, user_id, username and method as received', async (_name, members, expected) => {
    tokenResponseFactory = () => Response.json({ access_token: 'k', ...members });
    const token = await new ClientCredentialsClient(ISSUER).requestToken({ resource: 'https://api.example.com' });
    expect({ ...token }).toStrictEqual({ accessToken: 'k', ...expected });
  });

  function tokenCallBody(): URLSearchParams {
    const tokenCall = fetchMock.mock.calls.find(([url]) => url === TOKEN_ENDPOINT);
    expect(tokenCall).toBeDefined();
    const body = ((tokenCall![1] as RequestInit).body ?? '') as string;
    return new URLSearchParams(body);
  }

  function tokenCallHeaders(): Record<string, string> {
    const tokenCall = fetchMock.mock.calls.find(([url]) => url === TOKEN_ENDPOINT);
    expect(tokenCall).toBeDefined();
    return (tokenCall![1] as RequestInit).headers as Record<string, string>;
  }

  it('returns a TokenResponse and sends grant_type plus optional fields', async () => {
    const client = new ClientCredentialsClient(ISSUER);
    const token = await client.requestToken({
      resource: 'https://api.example.com',
      scope: 'read write',
      clientAssertion: 'assertion-jwt',
      clientAssertionType: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    });

    expect(token).toMatchObject({
      accessToken: 'issued-token',
      tokenType: 'Bearer',
      expiresIn: 3600,
      scope: ['read', 'write'],
    });

    const params = tokenCallBody();
    expect(params.get('grant_type')).toBe('client_credentials');
    expect(params.get('resource')).toBe('https://api.example.com');
    expect(params.get('scope')).toBe('read write');
    expect(params.get('client_assertion')).toBe('assertion-jwt');
    expect(params.get('client_assertion_type')).toBe(
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    );
  });

  it('sends only grant_type when called with no arguments', async () => {
    const client = new ClientCredentialsClient(ISSUER);
    await client.requestToken();

    const params = tokenCallBody();
    expect(params.get('grant_type')).toBe('client_credentials');
    expect([...params.keys()]).toEqual(['grant_type']);
  });

  it('omits optional fields from the wire body when not set', async () => {
    const client = new ClientCredentialsClient(ISSUER);
    await client.requestToken({ scope: 'read' });

    const params = tokenCallBody();
    expect(params.get('scope')).toBe('read');
    expect(params.has('resource')).toBe(false);
    expect(params.has('client_assertion')).toBe(false);
    expect(params.has('client_assertion_type')).toBe(false);
  });

  it('sends a Basic auth header when clientId and clientSecret are set', async () => {
    const client = new ClientCredentialsClient(ISSUER, { clientId: 'alice', clientSecret: 'shh' });
    await client.requestToken();

    const headers = tokenCallHeaders();
    expect(headers['Authorization']).toBe(`Basic ${btoa('alice:shh')}`);
  });

  it('resolves Basic auth from the credential by issuer when a credential is provided', async () => {
    const credential = new ClientSecret({
      'https://zone-a.keycard.cloud': ['id-a', 'sec-a'],
      'https://zone-b.keycard.cloud': ['id-b', 'sec-b'],
    });
    const client = new ClientCredentialsClient(ISSUER, { credential });

    await client.requestToken({}, { issuer: 'https://zone-b.keycard.cloud' });

    const headers = tokenCallHeaders();
    expect(headers['Authorization']).toBe(`Basic ${btoa('id-b:sec-b')}`);
  });

  it('uses Basic auth from a credential that only provides getAuth for client authentication', async () => {
    const getAuth = jest.fn(() => ({ clientId: 'custom-id', clientSecret: 'custom-secret' }));
    const credential: ApplicationCredential = {
      getAuth,
      prepareTokenExchangeRequest: async (subjectToken, resource) => ({ subjectToken, resource }),
    };
    const client = new ClientCredentialsClient(ISSUER, { credential });

    await client.requestToken();

    expect(getAuth).toHaveBeenCalledTimes(1);
    expect(getAuth).toHaveBeenCalledWith(ISSUER);
    expect(tokenCallHeaders()['Authorization']).toBe(`Basic ${btoa('custom-id:custom-secret')}`);

    fetchMock.mockClear();
    await client.requestToken({ clientAssertion: 'caller-jwt', clientId: 'request-id' });

    expect(getAuth).toHaveBeenCalledTimes(1);
    expect(tokenCallHeaders()['Authorization']).toBeUndefined();
    expect(tokenCallBody().get('client_assertion')).toBe('caller-jwt');
    expect(tokenCallBody().get('client_id')).toBe('request-id');
  });

  it.each([
    ['with a reason', 'custom_denial'],
    ['without a reason', undefined],
  ])('%s: preserves the optional denial reason and separate description', async (_name, reason) => {
    const payload = { error: 'access_denied', error_description: 'Denied', reason };
    tokenResponseFactory = () => Response.json(payload, { status: 400 });
    const client = new ClientCredentialsClient(ISSUER);

    await expect(client.requestToken()).rejects.toMatchObject({
      errorCode: 'access_denied', errorDescription: 'Denied', reason, retryable: false,
    });
  });

  it('throws an OAuthError with the status on an RFC 6749 error response', async () => {
    tokenResponseFactory = () =>
      new Response(
        JSON.stringify({
          error: 'invalid_client',
          error_description: 'client authentication failed',
        }),
        { status: 401, headers: { 'content-type': 'application/json' } },
      );

    const client = new ClientCredentialsClient(ISSUER);
    const failure = client.requestToken();
    await expect(failure).rejects.toBeInstanceOf(OAuthError);
    await expect(failure).rejects.toMatchObject({ status: 401, errorCode: 'invalid_client' });
  });

  it('throws OAuthError("invalid_response") with the HTTP status on a non-JSON error response', async () => {
    tokenResponseFactory = () => new Response('upstream failure', { status: 502 });

    const client = new ClientCredentialsClient(ISSUER);
    let thrown: unknown;
    try {
      await client.requestToken();
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(OAuthError);
    expect((thrown as OAuthError).errorCode).toBe('invalid_response');
    expect((thrown as OAuthError).message).toContain('HTTP 502');
    expect((thrown as OAuthError).status).toBe(502);
  });

  it('discovers the token endpoint once across multiple requests', async () => {
    const client = new ClientCredentialsClient(ISSUER);
    await client.requestToken();
    await client.requestToken();

    const metadataCalls = fetchMock.mock.calls.filter(([url]) =>
      String(url).includes('/.well-known/oauth-authorization-server'),
    );
    expect(metadataCalls).toHaveLength(1);
    const tokenCalls = fetchMock.mock.calls.filter(([url]) => url === TOKEN_ENDPOINT);
    expect(tokenCalls).toHaveLength(2);
  });

  it('bounds the token request with a timeout by default', async () => {
    const client = new ClientCredentialsClient(ISSUER);
    await client.requestToken();

    const tokenCall = fetchMock.mock.calls.find(([url]) => url === TOKEN_ENDPOINT);
    expect((tokenCall![1] as RequestInit).signal).toBeInstanceOf(AbortSignal);
  });

  it('rejects with a TimeoutError when the token endpoint does not answer within fetchTimeoutMs', async () => {
    fetchMock.mockImplementation(async (input: FetchInput, init?: FetchInit) => {
      const url = typeof input === 'string' ? input : (input as URL | Request).toString();
      if (url.includes('/.well-known/oauth-authorization-server')) {
        return mockMetadataResponse();
      }
      return hangUntilAborted(init);
    });

    const client = new ClientCredentialsClient(ISSUER, { fetchTimeoutMs: 50 });
    await expect(client.requestToken()).rejects.toMatchObject({ name: 'TimeoutError' });
  });

  it('throws when metadata does not advertise a token_endpoint', async () => {
    fetchMock.mockImplementation(async (input: FetchInput) => {
      const url = typeof input === 'string' ? input : (input as URL | Request).toString();
      if (url.includes('/.well-known/oauth-authorization-server')) {
        return new Response(JSON.stringify({ issuer: ISSUER }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    const client = new ClientCredentialsClient(ISSUER);
    await expect(client.requestToken()).rejects.toThrow(/does not advertise a token_endpoint/);
  });

  describe('client authentication lifted from an application credential', () => {
    const assertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    it.each(['app-123', undefined])('applies configured workload authentication (%s)', async (clientId) => {
      const credential = new WorkloadIdentity(async () => 'workload-jwt', { clientId });
      const authenticate = jest.spyOn(credential, 'clientAuthentication');
      const client = new ClientCredentialsClient(ISSUER, { credential });

      await client.requestToken({ scope: 'read' });

      expect(authenticate).toHaveBeenCalledTimes(1);
      expect(authenticate).toHaveBeenCalledWith(ISSUER, TOKEN_ENDPOINT);
      const fields = tokenCallBody();
      expect(fields.get('grant_type')).toBe('client_credentials');
      expect(fields.get('scope')).toBe('read');
      expect(fields.get('client_assertion')).toBe('workload-jwt');
      expect(fields.get('client_assertion_type')).toBe(assertionType);
      expect(fields.get('client_id')).toBe(clientId ?? null);
      expect(tokenCallHeaders()['Authorization']).toBeUndefined();
    });

    it('rejects a credential with separate Basic shorthand at construction', () => {
      const credential = new ClientSecret('configured', 'secret');
      expect(() => new ClientCredentialsClient(ISSUER, {
        credential, clientId: 'raw', clientSecret: 'secret',
      })).toThrow(ConfigurationError);
      expect(globalThis.fetch).not.toHaveBeenCalled();
    });

    it.each([
      new ClientSecret('configured', 'secret'),
      new WorkloadIdentity(async () => 'workload-jwt', { clientId: 'app-123' }),
    ])('bypasses configured %p for an explicit assertion', async (credential) => {
      const authenticate = jest.spyOn(credential, 'clientAuthentication');
      const client = new ClientCredentialsClient(ISSUER, { credential });
      for (const clientId of ['request-id', undefined]) {
        fetchMock.mockClear();
        await client.requestToken({
          clientAssertion: 'caller-jwt', clientAssertionType: assertionType, clientId,
        });
        const fields = tokenCallBody();
        expect(fields.get('client_assertion')).toBe('caller-jwt');
        expect(fields.get('client_assertion_type')).toBe(assertionType);
        expect(fields.get('client_id')).toBe(clientId ?? null);
        expect(tokenCallHeaders()['Authorization']).toBeUndefined();
      }
      expect(authenticate).not.toHaveBeenCalled();
    });

    /**
     * How a caller carries an assertion credential's proof into the grant:
     * client credentials has no subject, so only the client-auth fields of a
     * prepared token-exchange request are read.
     */
    async function clientAuthFields(
      credential: ApplicationCredential,
    ): Promise<Partial<ClientCredentialsRequest>> {
      const prepared = await credential.prepareTokenExchangeRequest(
        'client-credentials',
        'https://api.example.com',
      );
      if (!prepared.clientAssertion) return {};
      return {
        clientAssertion: prepared.clientAssertion,
        clientAssertionType: prepared.clientAssertionType,
        clientId: prepared.clientId,
      };
    }

    it('sends client_id alongside the assertion for a federation-rule WorkloadIdentity', async () => {
      const credential = new WorkloadIdentity(async () => 'workload-jwt', {
        clientId: 'app-123',
      });
      const client = new ClientCredentialsClient(ISSUER, { credential });

      await client.requestToken({
        resource: 'https://api.example.com',
        ...(await clientAuthFields(credential)),
      });

      const params = tokenCallBody();
      expect(params.get('client_assertion')).toBe('workload-jwt');
      expect(params.get('client_assertion_type')).toBe(
        'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      );
      expect(params.get('client_id')).toBe('app-123');
      expect(tokenCallHeaders()['Authorization']).toBeUndefined();
    });

    it('omits client_id for a subject-resolved WorkloadIdentity', async () => {
      const credential = new WorkloadIdentity(async () => 'workload-jwt');
      const client = new ClientCredentialsClient(ISSUER, { credential });

      await client.requestToken({
        resource: 'https://api.example.com',
        ...(await clientAuthFields(credential)),
      });

      const params = tokenCallBody();
      expect(params.get('client_assertion')).toBe('workload-jwt');
      expect(params.has('client_id')).toBe(false);
    });

    it('omits client_id for a ClientSecret, which authenticates at the HTTP layer', async () => {
      const credential = new ClientSecret('alice', 'shh');
      const client = new ClientCredentialsClient(ISSUER, { credential });

      await client.requestToken({
        resource: 'https://api.example.com',
        ...(await clientAuthFields(credential)),
      });

      const params = tokenCallBody();
      expect(params.has('client_assertion')).toBe(false);
      expect(params.has('client_id')).toBe(false);
      expect(tokenCallHeaders()['Authorization']).toBe(`Basic ${btoa('alice:shh')}`);
    });
  });
});
