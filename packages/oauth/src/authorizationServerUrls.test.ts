import { jest } from '@jest/globals';
import { parseOAuthError } from './tokenEndpointError.js';
import {
  beginAuthorization, ClientCredentialsClient, ClientSecret, ConfigurationError, DeviceGrantError,
  exchangeAuthorizationCode, fetchAuthorizationServerMetadata, fetchUserInfo, HTTPError, introspectToken,
  JWKSDiscoveryError, JWKSFetchError, JWKSOAuthKeyring, OAuthError, pollDeviceToken, refreshAuthorization,
  RefreshGrantError, registerClient, requestDeviceAuthorization, revokeToken, TokenEndpointDiscoveryError,
  TokenExchangeClient, TokenIntrospectionHTTPError, TokenRevocationHTTPError, waitForDeviceToken,
} from './index.js';
import { authenticate } from './pkce.js';

const HTTPS_ISSUER = 'https://zone.example.com';
const HTTP_ISSUER = 'http://zone.example.com';
const DISCOVERY_PATH = '/.well-known/oauth-authorization-server';
const credential = new ClientSecret('client', 'secret');
const client = { clientId: 'client', redirectUri: 'http://localhost/callback' };
const authorization = {
  deviceCode: 'device-code',
  userCode: 'USER',
  verificationUri: HTTPS_ISSUER + '/verify',
  expiresIn: 600,
  expiresAt: 600_000,
  interval: 5,
};
const clock = { now: () => 0, sleep: async () => {} };

function metadataFor(issuer: string) {
  return {
    issuer,
    token_endpoint: issuer + '/token',
    device_authorization_endpoint: issuer + '/device',
    jwks_uri: issuer + '/keys',
    introspection_endpoint: issuer + '/introspect',
    revocation_endpoint: issuer + '/revoke',
    registration_endpoint: issuer + '/register',
    userinfo_endpoint: issuer + '/userinfo',
    authorization_endpoint: issuer + '/authorize',
  };
}

type Metadata = ReturnType<typeof metadataFor>;
type Endpoint = Exclude<keyof Metadata, 'issuer'>;

const capabilities: Array<{
  name: string;
  endpoint: Endpoint;
  run: (issuer: string) => Promise<unknown>;
}> = [
  {
    name: 'token exchange', endpoint: 'token_endpoint',
    run: issuer => new TokenExchangeClient(issuer).exchangeToken({ subjectToken: 'subject-token' }),
  },
  {
    name: 'impersonation', endpoint: 'token_endpoint',
    run: issuer => new TokenExchangeClient(issuer).impersonate({ userIdentifier: 'user', resource: HTTPS_ISSUER }),
  },
  {
    name: 'client credentials', endpoint: 'token_endpoint',
    run: issuer => new ClientCredentialsClient(issuer, { credential }).requestToken(),
  },
  {
    name: 'device authorization', endpoint: 'device_authorization_endpoint',
    run: issuer => requestDeviceAuthorization(issuer, client),
  },
  {
    name: 'device token poll', endpoint: 'token_endpoint',
    run: issuer => pollDeviceToken(issuer, { ...client, authorization }),
  },
  {
    name: 'device token wait', endpoint: 'token_endpoint',
    run: issuer => waitForDeviceToken(issuer, { ...client, authorization, clock }),
  },
  {
    name: 'JWKS', endpoint: 'jwks_uri',
    run: issuer => new JWKSOAuthKeyring().key(issuer, 'key'),
  },
  {
    name: 'introspection', endpoint: 'introspection_endpoint',
    run: issuer => introspectToken(issuer, 'token', { credential }),
  },
  {
    name: 'revocation', endpoint: 'revocation_endpoint',
    run: issuer => revokeToken(issuer, 'token', client),
  },
  {
    name: 'client registration', endpoint: 'registration_endpoint',
    run: issuer => registerClient(issuer, {}),
  },
  {
    name: 'UserInfo', endpoint: 'userinfo_endpoint',
    run: issuer => fetchUserInfo(issuer, 'token'),
  },
  {
    name: 'authorization code exchange', endpoint: 'token_endpoint',
    run: issuer => exchangeAuthorizationCode(issuer, 'code', { ...client, codeVerifier: 'verifier' }),
  },
  {
    name: 'refresh grant', endpoint: 'token_endpoint',
    run: issuer => refreshAuthorization(issuer, { ...client, refreshToken: 'refresh-token' }),
  },
  {
    name: 'authorization redirect', endpoint: 'authorization_endpoint',
    run: issuer => beginAuthorization(issuer, client),
  },
];

afterEach(() => {
  jest.restoreAllMocks();
});

describe('authorization server URLs', () => {
  let publicJwk: JsonWebKey;

  beforeAll(async () => {
    const { publicKey } = await crypto.subtle.generateKey({
      name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256',
    }, true, ['sign', 'verify']);
    publicJwk = await crypto.subtle.exportKey('jwk', publicKey);
  });

  function mockServer(metadata: Metadata) {
    return jest.spyOn(globalThis, 'fetch').mockImplementation(async input => {
      switch (String(input)) {
        case metadata.issuer + DISCOVERY_PATH: return Response.json(metadata);
        case metadata.token_endpoint: return Response.json({ access_token: 'access', token_type: 'Bearer' });
        case metadata.device_authorization_endpoint: return Response.json({
          device_code: 'device-code', user_code: 'USER', verification_uri: metadata.issuer + '/verify', expires_in: 600,
        });
        case metadata.jwks_uri: return Response.json({ keys: [{ ...publicJwk, kid: 'key' }] });
        case metadata.introspection_endpoint: return Response.json({ active: true });
        case metadata.revocation_endpoint: return new Response(null, { status: 200 });
        case metadata.registration_endpoint: return Response.json({ client_id: 'client' });
        case metadata.userinfo_endpoint: return Response.json({ sub: 'user' });
        default: throw new Error(`Unexpected URL: ${String(input)}`);
      }
    });
  }

  it.each([
    { name: 'discovery', run: fetchAuthorizationServerMetadata },
    ...capabilities,
  ])('base row 12: $name rejects a non-loopback HTTP issuer before any request', async ({ run }) => {
    const fetch = mockServer(metadataFor(HTTP_ISSUER));
    await expect(run(HTTP_ISSUER)).rejects.toThrow(ConfigurationError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each(capabilities)('base row 12a: $name rejects a non-loopback HTTP endpoint', async ({ endpoint, run }) => {
    const fetch = mockServer({ ...metadataFor(HTTPS_ISSUER), [endpoint]: metadataFor(HTTP_ISSUER)[endpoint] });
    await expect(run(HTTPS_ISSUER)).rejects.toThrow(ConfigurationError);
    expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([HTTPS_ISSUER + DISCOVERY_PATH]);
  });

  describe.each(['http://localhost:8080', 'http://127.0.0.1', 'http://[::1]:3000'])('loopback issuer %s', issuer => {
    it.each(capabilities)('base row 12b: $name uses the advertised loopback endpoint', async ({ endpoint, run }) => {
      const metadata = metadataFor(issuer);
      const fetch = mockServer(metadata);
      const result = await run(issuer);
      expect(fetch.mock.calls.every(([, init]) => init?.redirect === 'manual')).toBe(true);
      if (endpoint === 'authorization_endpoint') {
        expect(result).toMatchObject({ url: expect.stringContaining(metadata[endpoint] + '?') });
        expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([issuer + DISCOVERY_PATH]);
      } else {
        expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([issuer + DISCOVERY_PATH, metadata[endpoint]]);
      }
    });
  });

  it('base row 12a: authenticate refuses an unsafe URL before opening the browser', async () => {
    const fetch = mockServer({ ...metadataFor(HTTPS_ISSUER), authorization_endpoint: HTTP_ISSUER + '/authorize' });
    const openBrowser = jest.fn();
    await expect(authenticate(HTTPS_ISSUER, { ...client, openBrowser })).rejects.toThrow(ConfigurationError);
    expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([HTTPS_ISSUER + DISCOVERY_PATH]);
    expect(openBrowser).not.toHaveBeenCalled();
  });

  it.each([
    (issuer: string, metadata: Metadata) => fetchUserInfo(issuer, 'token', { metadata }),
    (issuer: string, metadata: Metadata) => beginAuthorization(issuer, { ...client, metadata }),
    (issuer: string, metadata: Metadata) => exchangeAuthorizationCode(issuer, 'code', { ...client, codeVerifier: 'verifier', metadata }),
  ])('base row 12: caller-supplied metadata does not bypass issuer validation (%#)', async run => {
    const fetch = mockServer(metadataFor(HTTPS_ISSUER));
    await expect(run(HTTP_ISSUER, metadataFor(HTTPS_ISSUER))).rejects.toThrow(ConfigurationError);
    await expect(run(HTTPS_ISSUER, { ...metadataFor(HTTPS_ISSUER), issuer: HTTP_ISSUER })).rejects.toThrow(ConfigurationError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it('base row 12a: a bad token endpoint is not cached as a discovery failure', async () => {
    const metadata = metadataFor(HTTPS_ISSUER);
    const fetch = mockServer(metadata);
    fetch.mockResolvedValueOnce(Response.json({ ...metadata, token_endpoint: '' }));
    const client = new ClientCredentialsClient(HTTPS_ISSUER, { credential });
    await expect(client.requestToken()).rejects.toThrow(ConfigurationError);
    await expect(client.requestToken()).resolves.toMatchObject({ accessToken: 'access' });
    expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([
      HTTPS_ISSUER + DISCOVERY_PATH, HTTPS_ISSUER + DISCOVERY_PATH, metadata.token_endpoint,
    ]);
  });

  it.each(['', '/relative', 'ftp://localhost', 'http://localhost.example.com', 'http://128.0.0.1'])(
    'base row 12: discovery rejects invalid issuer %p',
    async issuer => {
      const fetch = mockServer(metadataFor(HTTPS_ISSUER));
      await expect(fetchAuthorizationServerMetadata(issuer)).rejects.toThrow(ConfigurationError);
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  it('base row 12b: discovery allows any loopback IPv4 in 127.0.0.0/8', async () => {
    const issuer = 'http://127.42.0.7';
    const metadata = metadataFor(issuer);
    const fetch = mockServer(metadata);
    await expect(fetchAuthorizationServerMetadata(issuer)).resolves.toMatchObject(metadata);
    expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([issuer + DISCOVERY_PATH]);
  });

  const REDIRECT_TARGET = 'https://redirect.example.com/target';

  it.each([
    { name: 'discovery', run: fetchAuthorizationServerMetadata, errorType: HTTPError, retryable: undefined },
    { name: 'token exchange', run: capabilities[0]!.run, errorType: TokenEndpointDiscoveryError, retryable: false },
    { name: 'impersonation', run: capabilities[1]!.run, errorType: TokenEndpointDiscoveryError, retryable: false },
    { name: 'client credentials', run: capabilities[2]!.run, errorType: TokenEndpointDiscoveryError, retryable: false },
    { name: 'device authorization', run: capabilities[3]!.run, errorType: DeviceGrantError, retryable: false },
    { name: 'device token poll', run: capabilities[4]!.run, errorType: DeviceGrantError, retryable: false },
    { name: 'device token wait', run: capabilities[5]!.run, errorType: DeviceGrantError, retryable: false },
    { name: 'JWKS', run: capabilities[6]!.run, errorType: JWKSDiscoveryError, retryable: false },
    { name: 'introspection', run: capabilities[7]!.run, errorType: TokenIntrospectionHTTPError, retryable: false },
    { name: 'revocation', run: capabilities[8]!.run, errorType: TokenRevocationHTTPError, retryable: false },
    { name: 'client registration', run: capabilities[9]!.run, errorType: HTTPError, retryable: undefined },
    { name: 'UserInfo', run: capabilities[10]!.run, errorType: HTTPError, retryable: undefined },
    { name: 'authorization code exchange', run: capabilities[11]!.run, errorType: HTTPError, retryable: undefined },
    { name: 'refresh grant', run: capabilities[12]!.run, errorType: HTTPError, retryable: undefined },
    { name: 'authorization redirect', run: capabilities[13]!.run, errorType: HTTPError, retryable: undefined },
  ])('base row 12c: $name rejects HTTP 302 on discovery with status 302 and does not follow it', async ({ run, errorType, retryable }) => {
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async input => {
      if (String(input) === HTTPS_ISSUER + DISCOVERY_PATH) {
        return Response.redirect(REDIRECT_TARGET, 302);
      }
      throw new Error(`Unexpected URL: ${String(input)}`);
    });

    let thrown: unknown;
    try {
      await run(HTTPS_ISSUER);
    } catch (e) {
      thrown = e;
    }

    expect(thrown).toBeInstanceOf(errorType);
    expect(thrown).toMatchObject({ status: 302, ...(retryable !== undefined ? { retryable } : {}) });
    expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([HTTPS_ISSUER + DISCOVERY_PATH]);
    expect(fetch.mock.calls.every(([, init]) => init?.redirect === 'manual')).toBe(true);
  });

  it.each([
    { ...capabilities[0]!, errorType: OAuthError, retryable: false },
    { ...capabilities[1]!, errorType: OAuthError, retryable: false },
    { ...capabilities[2]!, errorType: OAuthError, retryable: false },
    { ...capabilities[3]!, errorType: DeviceGrantError, retryable: false },
    { ...capabilities[4]!, errorType: DeviceGrantError, retryable: false },
    { ...capabilities[5]!, errorType: DeviceGrantError, retryable: false },
    { ...capabilities[6]!, errorType: JWKSFetchError, retryable: false },
    { ...capabilities[7]!, errorType: TokenIntrospectionHTTPError, retryable: false },
    { ...capabilities[8]!, errorType: TokenRevocationHTTPError, retryable: false },
    { ...capabilities[9]!, errorType: OAuthError, retryable: false },
    { ...capabilities[10]!, errorType: HTTPError, retryable: undefined },
    { ...capabilities[11]!, errorType: OAuthError, retryable: false },
    { ...capabilities[12]!, errorType: RefreshGrantError, retryable: false },
  ])('base row 12c: $name rejects HTTP 302 on its endpoint with status 302 and does not follow it', async ({ endpoint, run, errorType, retryable }) => {
    const metadata = metadataFor(HTTPS_ISSUER);
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async input => {
      if (String(input) === HTTPS_ISSUER + DISCOVERY_PATH) {
        return Response.json(metadata);
      }
      if (String(input) === metadata[endpoint]) {
        return Response.redirect(REDIRECT_TARGET, 302);
      }
      throw new Error(`Unexpected URL: ${String(input)}`);
    });

    let thrown: unknown;
    try {
      await run(HTTPS_ISSUER);
    } catch (e) {
      thrown = e;
    }

    expect(thrown).toBeInstanceOf(errorType);
    expect(thrown).toMatchObject({ status: 302, ...(retryable !== undefined ? { retryable } : {}) });
    expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([HTTPS_ISSUER + DISCOVERY_PATH, metadata[endpoint]]);
    expect(fetch.mock.calls.every(([, init]) => init?.redirect === 'manual')).toBe(true);
  });

  it('base row 12c: parseOAuthError ignores OAuth error bodies on 3xx statuses', () => {
    expect(parseOAuthError(JSON.stringify({ error: 'temporarily_unavailable' }), 302)).toBeUndefined();
    expect(parseOAuthError(JSON.stringify({ error: 'invalid_request' }), 307)).toBeUndefined();
  });

  it.each([
    { ...capabilities[0]!, errorType: OAuthError, retryable: false, errorCode: 'invalid_response' },
    { ...capabilities[1]!, errorType: OAuthError, retryable: false, errorCode: 'invalid_response' },
    { ...capabilities[2]!, errorType: OAuthError, retryable: false, errorCode: 'invalid_response' },
    { ...capabilities[3]!, errorType: DeviceGrantError, retryable: false, errorCode: 'invalid_response' },
    { ...capabilities[4]!, errorType: DeviceGrantError, retryable: false, errorCode: 'invalid_response' },
    { ...capabilities[5]!, errorType: DeviceGrantError, retryable: false, errorCode: 'invalid_response' },
    { ...capabilities[6]!, errorType: JWKSFetchError, retryable: false, errorCode: undefined },
    { ...capabilities[7]!, errorType: TokenIntrospectionHTTPError, retryable: false, errorCode: undefined },
    { ...capabilities[8]!, errorType: TokenRevocationHTTPError, retryable: false, errorCode: undefined },
    { ...capabilities[9]!, errorType: OAuthError, retryable: false, errorCode: 'invalid_response' },
    { ...capabilities[10]!, errorType: HTTPError, retryable: undefined, errorCode: undefined },
    { ...capabilities[11]!, errorType: OAuthError, retryable: false, errorCode: 'invalid_response' },
    { ...capabilities[12]!, errorType: RefreshGrantError, retryable: false, errorCode: 'invalid_response' },
  ])(
    'base row 12c: $name rejects HTTP 302 with an OAuth error body without reading the body or following it',
    async ({ endpoint, run, errorType, retryable, errorCode }) => {
      const metadata = metadataFor(HTTPS_ISSUER);
      let bodyRead = false;
      const encoded = new TextEncoder().encode(
        JSON.stringify({ error: 'temporarily_unavailable', error_description: 'retry later' }),
      );
      const stream = new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            bodyRead = true;
            controller.enqueue(encoded);
            controller.close();
          },
        },
        { highWaterMark: 0 },
      );
      const redirect = new Response(stream, {
        status: 302,
        headers: { Location: REDIRECT_TARGET, 'Content-Type': 'application/json' },
      });

      const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async input => {
        if (String(input) === HTTPS_ISSUER + DISCOVERY_PATH) {
          return Response.json(metadata);
        }
        if (String(input) === metadata[endpoint]) {
          return redirect;
        }
        throw new Error(`Unexpected URL: ${String(input)}`);
      });

      let thrown: unknown;
      try {
        await run(HTTPS_ISSUER);
      } catch (e) {
        thrown = e;
      }

      expect(thrown).toBeInstanceOf(errorType);
      expect(thrown).toMatchObject({
        status: 302,
        ...(retryable !== undefined ? { retryable } : {}),
        ...(errorCode !== undefined ? { errorCode } : {}),
      });
      expect(bodyRead).toBe(false);
      expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([HTTPS_ISSUER + DISCOVERY_PATH, metadata[endpoint]]);
      expect(fetch.mock.calls.every(([, init]) => init?.redirect === 'manual')).toBe(true);
    },
  );
});
