import { jest } from '@jest/globals';
import {
  JWKSDiscoveryError,
  JWKSError,
  JWKSFetchError,
  JWKSKeyNotFoundError,
  JWKSUriValidationError,
} from './errors.js';

// Mock discovery module before importing keyring
const mockFetchMetadata = jest.fn<(issuer: string, options?: { signal?: AbortSignal }) => Promise<{ issuer: string; jwks_uri?: string }>>();
jest.unstable_mockModule('./discovery.js', () => ({
  fetchAuthorizationServerMetadata: mockFetchMetadata,
}));

// Mock global fetch for JWKS responses
const originalFetch = globalThis.fetch;
const mockFetch = jest.fn<typeof globalThis.fetch>();
globalThis.fetch = mockFetch;

// Import after mocking
const { JWKSOAuthKeyring } = await import('./keyring.js');

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

const TEST_ISSUER = 'https://auth.example.com';
const TEST_KID = 'test-key-1';
const TEST_JWKS_URI = 'https://auth.example.com/.well-known/jwks.json';

// RSA public key from RFC 7515 Appendix A.2
const RSA_PUBLIC_JWK = {
  kty: 'RSA',
  kid: TEST_KID,
  n: 'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ',
  e: 'AQAB',
};

function makeJwksResponse(keys = [RSA_PUBLIC_JWK]) {
  return new Response(JSON.stringify({ keys }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

function setupMocks(jwksUri = TEST_JWKS_URI) {
  mockFetchMetadata.mockResolvedValue({
    issuer: TEST_ISSUER,
    jwks_uri: jwksUri,
  });
  mockFetch.mockResolvedValue(makeJwksResponse());
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

afterEach(() => {
  jest.clearAllMocks();
});

afterAll(() => {
  globalThis.fetch = originalFetch;
});

describe('JWKSOAuthKeyring', () => {

  describe('caching', () => {
    it('row 2: caches keys between consecutive lookups for the same issuer, kid and alg', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring();

      const key1 = await keyring.key(TEST_ISSUER, TEST_KID, 'RS256');
      const key2 = await keyring.key(TEST_ISSUER, TEST_KID, 'RS256');

      expect(key1).toBe(key2);
      // Discovery: 1 call. JWKS fetch: 1 call. Total: 2 (not 4).
      expect(mockFetchMetadata).toHaveBeenCalledTimes(1);
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('caches discovery across different kids from the same issuer', async () => {
      const kid2 = 'test-key-2';
      const publicJwk2 = { ...RSA_PUBLIC_JWK, kid: kid2 };

      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: TEST_JWKS_URI,
      });
      mockFetch.mockResolvedValue(makeJwksResponse([RSA_PUBLIC_JWK, publicJwk2]));

      const keyring = new JWKSOAuthKeyring();
      await keyring.key(TEST_ISSUER, TEST_KID);

      // Reset fetch mock to track second call
      mockFetch.mockClear();
      mockFetch.mockResolvedValue(makeJwksResponse([RSA_PUBLIC_JWK, publicJwk2]));

      await keyring.key(TEST_ISSUER, kid2);

      // Discovery should NOT be called again (cached)
      expect(mockFetchMetadata).toHaveBeenCalledTimes(1);
      // kid2 was in the key set already fetched: no second JWKS fetch
      expect(mockFetch).not.toHaveBeenCalled();
    });

    it('re-fetches after key TTL expires', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring({ keyTtlMs: 0 });

      await keyring.key(TEST_ISSUER, TEST_KID);

      // With TTL=0, the key should be expired immediately
      mockFetch.mockResolvedValue(makeJwksResponse());
      await keyring.key(TEST_ISSUER, TEST_KID);

      // JWKS fetch should be called twice (cache expired)
      expect(mockFetch).toHaveBeenCalledTimes(2);
      // Discovery should still be cached (different TTL)
      expect(mockFetchMetadata).toHaveBeenCalledTimes(1);
    });

    it('re-discovers after discovery TTL expires', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring({ discoveryTtlMs: 0, keyTtlMs: 0 });

      await keyring.key(TEST_ISSUER, TEST_KID);

      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: TEST_JWKS_URI,
      });
      mockFetch.mockResolvedValue(makeJwksResponse());

      await keyring.key(TEST_ISSUER, TEST_KID);

      expect(mockFetchMetadata).toHaveBeenCalledTimes(2);
      expect(mockFetch).toHaveBeenCalledTimes(2);
    });
  });

  describe('invalidate', () => {
    it('forces re-fetch after invalidation', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring();

      await keyring.key(TEST_ISSUER, TEST_KID);
      expect(mockFetchMetadata).toHaveBeenCalledTimes(1);
      expect(mockFetch).toHaveBeenCalledTimes(1);

      keyring.invalidate(TEST_ISSUER, TEST_KID);

      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: TEST_JWKS_URI,
      });
      mockFetch.mockResolvedValue(makeJwksResponse());

      await keyring.key(TEST_ISSUER, TEST_KID);
      expect(mockFetchMetadata).toHaveBeenCalledTimes(2);
      expect(mockFetch).toHaveBeenCalledTimes(2);
    });
  });

  describe('concurrency', () => {
    it('row 9: deduplicates concurrent requests for the same issuer, kid and alg', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring();

      const [key1, key2, key3] = await Promise.all([
        keyring.key(TEST_ISSUER, TEST_KID, 'RS256'),
        keyring.key(TEST_ISSUER, TEST_KID, 'RS256'),
        keyring.key(TEST_ISSUER, TEST_KID, 'RS256'),
      ]);

      expect(key1).toBe(key2);
      expect(key2).toBe(key3);
      expect(mockFetchMetadata).toHaveBeenCalledTimes(1);
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });
  });

  describe('SSRF protection', () => {
    it('rejects jwks_uri with different origin than issuer', async () => {
      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: 'https://evil.example.com/.well-known/jwks.json',
      });
      const keyring = new JWKSOAuthKeyring();

      await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toThrow(
        /JWKS URI origin .* does not match issuer origin/,
      );
      // Should NOT have fetched the JWKS endpoint
      expect(mockFetch).not.toHaveBeenCalled();
    });

    it('allows jwks_uri with same origin as issuer', async () => {
      setupMocks('https://auth.example.com/keys/jwks.json');
      const keyring = new JWKSOAuthKeyring();

      await expect(keyring.key(TEST_ISSUER, TEST_KID)).resolves.toBeDefined();
    });
  });

  describe('error handling', () => {
    it('throws when key kid is not found in JWKS', async () => {
      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: TEST_JWKS_URI,
      });
      mockFetch.mockResolvedValue(makeJwksResponse([]));

      const keyring = new JWKSOAuthKeyring();
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toThrow(
        `Failed to find key "${TEST_KID}" of "${TEST_ISSUER}"`,
      );
    });

    it('throws when discovery returns no jwks_uri', async () => {
      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
      });

      const keyring = new JWKSOAuthKeyring();
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toThrow(
        `No JSON Web Key Set available for "${TEST_ISSUER}"`,
      );
    });

    it('throws when JWKS fetch returns non-200', async () => {
      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: TEST_JWKS_URI,
      });
      mockFetch.mockResolvedValue(new Response('Not Found', { status: 404 }));

      const keyring = new JWKSOAuthKeyring();
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toThrow(
        /Failed to fetch JWKS.*HTTP 404/,
      );
    });

    it('row 10: defers a later key-set fetch after a network failure', async () => {
      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: TEST_JWKS_URI,
      });
      mockFetch.mockRejectedValueOnce(new TypeError('connection reset'));

      const keyring = new JWKSOAuthKeyring();
      const now = performance.now();
      const clock = jest.spyOn(performance, 'now').mockReturnValue(now);
      try {
        await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toBeInstanceOf(JWKSFetchError);
        await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toBeInstanceOf(JWKSFetchError);
        expect(mockFetch).toHaveBeenCalledTimes(1);
        clock.mockReturnValue(now + 1200);
        mockFetch.mockResolvedValueOnce(makeJwksResponse());
        const key = await keyring.key(TEST_ISSUER, TEST_KID);
        expect(key).toBeDefined();
        expect(mockFetch).toHaveBeenCalledTimes(2);
      } finally {
        clock.mockRestore();
      }
    });

    it('row 11: defers discovery after a network failure', async () => {
      const now = performance.now();
      const clock = jest.spyOn(performance, 'now').mockReturnValue(now);
      try {
        mockFetchMetadata.mockRejectedValueOnce(new TypeError('connection reset'));
        const keyring = new JWKSOAuthKeyring();
        await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toThrow('connection reset');
        await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toBeInstanceOf(JWKSDiscoveryError);
        expect(mockFetchMetadata).toHaveBeenCalledTimes(1);
        clock.mockReturnValue(now + 1200);
        setupMocks();
        await expect(keyring.key(TEST_ISSUER, TEST_KID)).resolves.toBeDefined();
      } finally {
        clock.mockRestore();
      }
    });

    it('row 20: caps Retry-After at 60 seconds and shares the failure across kids', async () => {
      setupMocks();
      const now = performance.now();
      const clock = jest.spyOn(performance, 'now').mockReturnValue(now);
      try {
        mockFetch.mockResolvedValueOnce(new Response('', { status: 429, headers: { 'Retry-After': '120' } }));
        const keyring = new JWKSOAuthKeyring();
        await expect(keyring.key(TEST_ISSUER, 'another-kid')).rejects.toMatchObject({ retryable: true });
        clock.mockReturnValue(now + 59999);
        await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toBeInstanceOf(JWKSFetchError);
        expect(mockFetch).toHaveBeenCalledTimes(1);
        clock.mockReturnValue(now + 60000);
        await expect(keyring.key(TEST_ISSUER, TEST_KID)).resolves.toBeDefined();
        expect(mockFetch).toHaveBeenCalledTimes(2);
      } finally {
        clock.mockRestore();
      }
    });

    it('row 10: a malformed JWKS is a non-retryable typed error', async () => {
      setupMocks();
      mockFetch.mockResolvedValueOnce(new Response('{"keys":42}'));
      const keyring = new JWKSOAuthKeyring();
      await expect(keyring.key(TEST_ISSUER, TEST_KID))
        .rejects.toMatchObject({ name: 'JWKSFetchError', retryable: false, cause: expect.any(Error) });
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).resolves.toBeDefined();
    });

    it.each(['invalidate', 'clear'])('row 11: %s ignores a pending discovery failure', async (operation) => {
      setupMocks();
      let reject!: (error: Error) => void;
      mockFetchMetadata.mockImplementationOnce(() => new Promise((_, fail) => { reject = fail; }));
      const keyring = new JWKSOAuthKeyring();
      const pending = keyring.key(TEST_ISSUER, TEST_KID);
      if (operation === 'clear') keyring.clear();
      else keyring.invalidate(TEST_ISSUER, TEST_KID);
      reject(new TypeError('connection reset'));
      await expect(pending).rejects.toThrow('connection reset');
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).resolves.toBeDefined();
      expect(mockFetchMetadata).toHaveBeenCalledTimes(2);
    });

    it('row 11: caps discovery cooldowns and evicts the oldest issuer', async () => {
      jest.useFakeTimers();
      try {
        const keyring = new JWKSOAuthKeyring();
        mockFetchMetadata.mockRejectedValue(new TypeError('connection reset'));
        for (let i = 0; i <= 128; i++) {
          await expect(keyring.key(`https://issuer${i}.example.com`, TEST_KID)).rejects.toThrow('connection reset');
        }
        await expect(keyring.key('https://issuer128.example.com', TEST_KID)).rejects.toThrow('connection reset');
        expect(mockFetchMetadata).toHaveBeenCalledTimes(129);
        await expect(keyring.key('https://issuer0.example.com', TEST_KID)).rejects.toThrow('connection reset');
        expect(mockFetchMetadata).toHaveBeenCalledTimes(130);
      } finally {
        jest.useRealTimers();
      }
    });
  });

  describe('constructor defaults', () => {
    it('works with no arguments (backward compatible)', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring();
      const key = await keyring.key(TEST_ISSUER, TEST_KID);
      expect(key).toBeDefined();
    });

    it('accepts custom TTL options', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring({
        keyTtlMs: 1000,
        discoveryTtlMs: 2000,
        fetchTimeoutMs: 5000,
      });
      const key = await keyring.key(TEST_ISSUER, TEST_KID);
      expect(key).toBeDefined();
    });
  });

  describe('fetch timeouts', () => {
    it('passes AbortSignal to discovery fetch', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring({ fetchTimeoutMs: 5000 });
      await keyring.key(TEST_ISSUER, TEST_KID);

      // Verify that discovery was called with a signal option
      expect(mockFetchMetadata).toHaveBeenCalledWith(
        TEST_ISSUER,
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
    });

    it('passes AbortSignal to JWKS fetch', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring({ fetchTimeoutMs: 5000 });
      await keyring.key(TEST_ISSUER, TEST_KID);

      expect(mockFetch).toHaveBeenCalledWith(
        TEST_JWKS_URI,
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
    });
  });

  describe('key cache bound', () => {
    it('evicts the oldest key when the cache is full', async () => {
      const keys = [
        { ...RSA_PUBLIC_JWK, kid: 'k1' },
        { ...RSA_PUBLIC_JWK, kid: 'k2' },
        { ...RSA_PUBLIC_JWK, kid: 'k3' },
      ];
      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: TEST_JWKS_URI,
      });

      const keyring = new JWKSOAuthKeyring({ keyCacheMaxEntries: 2 });

      mockFetch.mockResolvedValue(makeJwksResponse(keys));
      const k1 = await keyring.key(TEST_ISSUER, 'k1');
      await keyring.key(TEST_ISSUER, 'k2');
      const k3 = await keyring.key(TEST_ISSUER, 'k3'); // cache full at 2: evicts oldest (k1)
      // One JWKS fetch held all three kids.
      expect(mockFetch).toHaveBeenCalledTimes(1);

      // k3 is the newest entry and is still cached: the same CryptoKey.
      expect(await keyring.key(TEST_ISSUER, 'k3')).toBe(k3);

      // k1 was evicted: it is imported again from the cached key set, so it
      // is a new CryptoKey, and still no new fetch.
      expect(await keyring.key(TEST_ISSUER, 'k1')).not.toBe(k1);
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });
  });

  describe('typed errors', () => {
    it('throws JWKSUriValidationError for a cross-origin jwks_uri', async () => {
      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: 'https://evil.example.com/.well-known/jwks.json',
      });
      const keyring = new JWKSOAuthKeyring();
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toBeInstanceOf(
        JWKSUriValidationError,
      );
    });

    it('throws JWKSDiscoveryError when discovery advertises no jwks_uri', async () => {
      mockFetchMetadata.mockResolvedValue({ issuer: TEST_ISSUER });
      const keyring = new JWKSOAuthKeyring();
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toBeInstanceOf(
        JWKSDiscoveryError,
      );
    });

    it('throws JWKSFetchError when the JWKS endpoint returns non-2xx', async () => {
      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: TEST_JWKS_URI,
      });
      mockFetch.mockResolvedValue(new Response('nope', { status: 500 }));
      const keyring = new JWKSOAuthKeyring();
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toBeInstanceOf(
        JWKSFetchError,
      );
    });

    it('throws JWKSKeyNotFoundError when the kid is absent from the JWKS', async () => {
      mockFetchMetadata.mockResolvedValue({
        issuer: TEST_ISSUER,
        jwks_uri: TEST_JWKS_URI,
      });
      mockFetch.mockResolvedValue(makeJwksResponse([]));
      const keyring = new JWKSOAuthKeyring();
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toBeInstanceOf(
        JWKSKeyNotFoundError,
      );
    });

    it('every JWKS error shares the JWKSError base', async () => {
      mockFetchMetadata.mockResolvedValue({ issuer: TEST_ISSUER });
      const keyring = new JWKSOAuthKeyring();
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).rejects.toBeInstanceOf(
        JWKSError,
      );
    });
  });

  describe('unknown kid refetch cooldown', () => {
    it('refetches the JWKS at most once per cooldown for kids it does not hold', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring();
      await keyring.key(TEST_ISSUER, TEST_KID);
      expect(mockFetch).toHaveBeenCalledTimes(1);

      // A forged token can name any kid; none of these may cost a fetch.
      for (let i = 0; i < 5; i++) {
        await expect(keyring.key(TEST_ISSUER, `forged-${i}`)).rejects.toBeInstanceOf(JWKSKeyNotFoundError);
      }
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('picks up a rotated-in key once the cooldown has passed', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring({ jwksRefetchCooldownMs: 0 });
      await keyring.key(TEST_ISSUER, TEST_KID);

      const rotated = { ...RSA_PUBLIC_JWK, kid: 'rotated' };
      mockFetch.mockResolvedValue(makeJwksResponse([RSA_PUBLIC_JWK, rotated]));
      await expect(keyring.key(TEST_ISSUER, 'rotated')).resolves.toBeDefined();
      expect(mockFetch).toHaveBeenCalledTimes(2);
    });

    it('shares one JWKS fetch between concurrent misses for different kids', async () => {
      const keys = [{ ...RSA_PUBLIC_JWK, kid: 'a' }, { ...RSA_PUBLIC_JWK, kid: 'b' }];
      mockFetchMetadata.mockResolvedValue({ issuer: TEST_ISSUER, jwks_uri: TEST_JWKS_URI });
      mockFetch.mockImplementation(async () => makeJwksResponse(keys));
      const keyring = new JWKSOAuthKeyring();

      await Promise.all([keyring.key(TEST_ISSUER, 'a'), keyring.key(TEST_ISSUER, 'b')]);
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('drops the cached key set on invalidate', async () => {
      setupMocks();
      const keyring = new JWKSOAuthKeyring();
      await keyring.key(TEST_ISSUER, TEST_KID);
      keyring.invalidate(TEST_ISSUER, TEST_KID);

      const rotated = { ...RSA_PUBLIC_JWK, kid: 'rotated' };
      mockFetch.mockResolvedValue(makeJwksResponse([rotated]));
      await expect(keyring.key(TEST_ISSUER, 'rotated')).resolves.toBeDefined();
      expect(mockFetch).toHaveBeenCalledTimes(2);
    });
  });

  describe('key sets with entries the keyring cannot use (jwks-caching rows 21 to 23a)', () => {
    const AKP_KID = 'pq-key-1';
    const AKP_PUBLIC_JWK = { kty: 'AKP', alg: 'ML-DSA-44', kid: AKP_KID, use: 'sig', pub: 'A'.repeat(1750) };

    function jwksResponse(keys: unknown[]): Response {
      return new Response(JSON.stringify({ keys }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    it('row 21: an AKP key next to the RSA key does not fail the fetch', async () => {
      setupMocks();
      mockFetch.mockResolvedValue(jwksResponse([RSA_PUBLIC_JWK, AKP_PUBLIC_JWK]));
      const keyring = new JWKSOAuthKeyring();

      const key = await keyring.key(TEST_ISSUER, TEST_KID, 'RS256');
      expect(key.algorithm.name).toBe('RSASSA-PKCS1-v1_5');
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('row 22: a kid that names the AKP key is key-not-found, not a fetch error', async () => {
      setupMocks();
      mockFetch.mockResolvedValue(jwksResponse([RSA_PUBLIC_JWK, AKP_PUBLIC_JWK]));
      const keyring = new JWKSOAuthKeyring({ jwksRefetchCooldownMs: 0 });

      await expect(keyring.key(TEST_ISSUER, TEST_KID, 'RS256')).resolves.toBeDefined();
      const lookup = keyring.key(TEST_ISSUER, AKP_KID, 'RS256');
      await expect(lookup).rejects.toBeInstanceOf(JWKSKeyNotFoundError);
      await expect(lookup).rejects.not.toBeInstanceOf(JWKSFetchError);
      // The set stays cached: the RSA kid resolves with no further fetch.
      await expect(keyring.key(TEST_ISSUER, TEST_KID)).resolves.toBeDefined();
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('retries a skipped kid after the warm JWKS expires', async () => {
      jest.useFakeTimers();
      try {
        setupMocks();
        mockFetch.mockResolvedValue(jwksResponse([RSA_PUBLIC_JWK, { ...AKP_PUBLIC_JWK, pub: '*' }]));
        const keyTtlMs = 1000;
        const keyring = new JWKSOAuthKeyring({ keyTtlMs });

        await keyring.key(TEST_ISSUER, TEST_KID);
        await expect(keyring.key(TEST_ISSUER, AKP_KID)).rejects.toBeInstanceOf(JWKSKeyNotFoundError);
        expect(mockFetch).toHaveBeenCalledTimes(1);

        mockFetch.mockResolvedValue(jwksResponse([RSA_PUBLIC_JWK, { ...RSA_PUBLIC_JWK, kid: AKP_KID }]));
        jest.setSystemTime(Date.now() + keyTtlMs);
        await expect(keyring.key(TEST_ISSUER, AKP_KID)).resolves.toBeDefined();
        expect(mockFetch).toHaveBeenCalledTimes(2);
      } finally {
        jest.useRealTimers();
      }
    });

    it('row 23: unregistered, OKP and malformed entries are skipped', async () => {
      setupMocks();
      const entries = [
        { kty: 'XYZ', kid: 'xyz' },
        { kty: 'OKP', crv: 'Ed25519', kid: 'okp', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' },
        { kty: 'EC', crv: 'P-256', kid: 'ec', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0' },
        { kty: 'RSA', kid: 'no-n', e: 'AQAB' },
        { ...RSA_PUBLIC_JWK, kid: 'rs512', alg: 'RS512' },
        { ...RSA_PUBLIC_JWK, kid: 'enc', use: 'enc' },
        { ...RSA_PUBLIC_JWK, kid: 'n-not-string', n: 42 },
        'not an object',
        RSA_PUBLIC_JWK,
      ];
      mockFetch.mockResolvedValue(jwksResponse(entries));
      const keyring = new JWKSOAuthKeyring();

      await expect(keyring.key(TEST_ISSUER, TEST_KID)).resolves.toBeDefined();
      for (const kid of ['xyz', 'okp', 'ec', 'no-n', 'rs512', 'enc', 'n-not-string']) {
        await expect(keyring.key(TEST_ISSUER, kid)).rejects.toBeInstanceOf(JWKSKeyNotFoundError);
      }
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('row 23a: returns the RSA key when a preceding AKP entry shares its kid', async () => {
      setupMocks();
      const kid = 'k1';
      const rsa = { ...RSA_PUBLIC_JWK, kid };
      mockFetch.mockResolvedValue(jwksResponse([{ ...AKP_PUBLIC_JWK, kid }, rsa]));
      const keyring = new JWKSOAuthKeyring();

      const key = await keyring.key(TEST_ISSUER, kid, 'RS256');
      await expect(crypto.subtle.exportKey('jwk', key)).resolves.toMatchObject({
        kty: rsa.kty,
        alg: 'RS256',
        n: rsa.n,
        e: rsa.e,
      });
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it.each(['n', 'e'])('returns the usable RSA key when a preceding same-kid RSA entry has an empty %s', async (member) => {
      setupMocks();
      mockFetch.mockResolvedValue(jwksResponse([{ ...RSA_PUBLIC_JWK, [member]: '' }, RSA_PUBLIC_JWK]));
      const keyring = new JWKSOAuthKeyring();

      const key = await keyring.key(TEST_ISSUER, TEST_KID);
      await expect(crypto.subtle.exportKey('jwk', key)).resolves.toMatchObject({
        n: RSA_PUBLIC_JWK.n,
        e: RSA_PUBLIC_JWK.e,
      });
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('returns the usable RSA key after an earlier same-kid RSA entry fails to import', async () => {
      setupMocks();
      const kid = 'k1';
      const rsa = { ...RSA_PUBLIC_JWK, kid, alg: 'RS256' };
      const unimportable = { ...rsa, e: 'Aw' };
      mockFetch.mockResolvedValue(jwksResponse([unimportable, rsa]));
      const importKey = jest.spyOn(crypto.subtle, 'importKey')
        .mockRejectedValueOnce(new DOMException('Cannot import JWK', 'DataError'));
      try {
        const key = await new JWKSOAuthKeyring().key(TEST_ISSUER, kid);
        await expect(crypto.subtle.exportKey('jwk', key)).resolves.toMatchObject({ n: rsa.n, e: rsa.e });
        expect(importKey).toHaveBeenNthCalledWith(1, 'jwk', unimportable, expect.any(Object), true, ['verify']);
        expect(importKey).toHaveBeenNthCalledWith(2, 'jwk', rsa, expect.any(Object), true, ['verify']);
        expect(mockFetch).toHaveBeenCalledTimes(1);
      } finally {
        importKey.mockRestore();
      }
    });

    it('preserves a TypeError from key import and does not try another candidate', async () => {
      setupMocks();
      mockFetch.mockResolvedValue(jwksResponse([{ ...RSA_PUBLIC_JWK, e: 'Aw' }, RSA_PUBLIC_JWK]));
      const error = new TypeError('Unexpected import failure');
      const importKey = jest.spyOn(crypto.subtle, 'importKey').mockRejectedValueOnce(error);
      try {
        await expect(new JWKSOAuthKeyring().key(TEST_ISSUER, TEST_KID)).rejects.toBe(error);
        expect(importKey).toHaveBeenCalledTimes(1);
      } finally {
        importKey.mockRestore();
      }
    });

    it('reports a DOMException from key import as the cause of a key-not-found error', async () => {
      setupMocks();
      const cause = new DOMException('Cannot import JWK', 'DataError');
      const importKey = jest.spyOn(crypto.subtle, 'importKey').mockRejectedValueOnce(cause);
      try {
        const lookup = new JWKSOAuthKeyring().key(TEST_ISSUER, TEST_KID);
        await expect(lookup).rejects.toBeInstanceOf(JWKSKeyNotFoundError);
        await expect(lookup).rejects.toMatchObject({ cause });
      } finally {
        importKey.mockRestore();
      }
    });

    it('still fails the fetch for a document without a keys array', async () => {
      setupMocks();
      mockFetch.mockResolvedValue(new Response(JSON.stringify({ key: [RSA_PUBLIC_JWK] })));
      const keyring = new JWKSOAuthKeyring();

      await expect(keyring.key(TEST_ISSUER, TEST_KID))
        .rejects.toMatchObject({ name: 'JWKSFetchError', retryable: false });
    });
  });
});
