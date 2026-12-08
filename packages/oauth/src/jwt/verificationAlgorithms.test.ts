import { readFileSync } from 'node:fs';
import { jest } from '@jest/globals';
import { ConfigurationError, InvalidTokenError, JWKSKeyNotFoundError } from '../errors.js';
import { JWKSOAuthKeyring } from '../keyring.js';
import { JWTVerifier } from './verifier.js';

type MlDsa = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
type AkpJwk = { kty: 'AKP'; kid: string; alg: MlDsa; pub: string };

// Companion access-token signatures and public keys from keycard-sdk-spec
// specs/jwt-jwks/vectors/ml-dsa.json at 4f2eb972.
const vectors = JSON.parse(readFileSync(new URL('./ml-dsa.test-vectors.json', import.meta.url), 'utf8')) as {
  claims: { iss: string; sub: string; aud: string; exp: number; iat: number; client_id: string };
  clock: number;
  trusted_issuer: string;
  audience: string;
} & Record<MlDsa, { jwk: AkpJwk; header: string; signature: string }>;
const ISSUER = vectors.trusted_issuer;
const JWKS_URI = `${ISSUER}/jwks`;
const verifierOptions = { issuers: ISSUER, audiences: vectors.audience };
const ml44 = vectors['ML-DSA-44'];
const ml65 = vectors['ML-DSA-65'];

function mlToken(alg: MlDsa, signature = vectors[alg].signature): string {
  const claims = Buffer.from(JSON.stringify(vectors.claims)).toString('base64url');
  return `${vectors[alg].header}.${claims}.${signature}`;
}

const nativeMlDsa = await (async () => {
  try {
    await crypto.subtle.importKey(
      'raw-public' as 'raw', Uint8Array.from(Buffer.from(ml44.jwk.pub, 'base64url')), ml44.jwk.alg, false, ['verify'],
    );
    return true;
  } catch (error) {
    if (error && typeof error === 'object' && 'name' in error &&
      (error.name === 'TypeError' || error.name === 'NotSupportedError')) return false;
    throw error;
  }
})();
const nativeIt = nativeMlDsa ? it : it.skip;

function serveJwks(...keys: unknown[]) {
  return jest.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
    if (String(url) === JWKS_URI) return Response.json({ keys });
    expect(String(url)).toBe(`${ISSUER}/.well-known/oauth-authorization-server`);
    return Response.json({ issuer: ISSUER, jwks_uri: JWKS_URI });
  });
}

let rsa: CryptoKeyPair;
let rsaJwk: JsonWebKey;
let p256: CryptoKeyPair;
let ecJwk: JsonWebKey;

beforeAll(async () => {
  [rsa, p256] = await Promise.all([
    crypto.subtle.generateKey({
      name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256', modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
    }, true, ['sign', 'verify']),
    crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']),
  ]);
  [rsaJwk, ecJwk] = await Promise.all([
    crypto.subtle.exportKey('jwk', rsa.publicKey),
    crypto.subtle.exportKey('jwk', p256.publicKey),
  ]);
});

beforeEach(() => {
  jest.spyOn(Date, 'now').mockReturnValue(vectors.clock * 1000);
});
afterEach(() => {
  jest.restoreAllMocks();
});

async function signToken(alg: 'RS256' | 'ES256', kid: string, key: CryptoKey): Promise<string> {
  const header = Buffer.from(JSON.stringify({ alg, kid })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(vectors.claims)).toString('base64url');
  const input = `${header}.${payload}`;
  const params = alg === 'RS256' ? 'RSASSA-PKCS1-v1_5' : { name: 'ECDSA', hash: 'SHA-256' };
  const signature = await crypto.subtle.sign(params, key, new TextEncoder().encode(input));
  return `${input}.${Buffer.from(signature).toString('base64url')}`;
}

describe('JWT Signing and Verification v2', () => {
  nativeIt.each([
    ['17a', 'ML-DSA-44'],
    ['17b', 'ML-DSA-65'],
    ['17c', 'ML-DSA-87'],
  ] as const)('row %s: verifies the %s access token with its AKP key (JWKS row 24)', async (_, alg) => {
    const jwk = vectors[alg].jwk;
    const fetch = serveJwks({ ...rsaJwk, kid: 'rsa' }, jwk);
    const keyring = new JWKSOAuthKeyring();
    const key = await keyring.key(ISSUER, jwk.kid, alg);
    expect(key.algorithm.name).toBe(alg);
    const verifier = new JWTVerifier(keyring, { ...verifierOptions, algorithms: [alg] });
    await expect(verifier.verify(mlToken(alg))).resolves.toEqual(vectors.claims);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  nativeIt('row 18: rejects a bit flip in the ML-DSA-65 signature', async () => {
    serveJwks(ml65.jwk);
    const verifier = new JWTVerifier(new JWKSOAuthKeyring(), { ...verifierOptions, algorithms: ['ML-DSA-65'] });
    const tampered = Buffer.from(ml65.signature, 'base64url');
    tampered[0] ^= 0x80;
    await expect(verifier.verify(mlToken('ML-DSA-65', tampered.toString('base64url'))))
      .rejects.toThrow(InvalidTokenError);
  });

  nativeIt('row 19: rejects an allowed ML-DSA-44 key returned for ML-DSA-65', async () => {
    serveJwks(ml44.jwk);
    const key = await new JWKSOAuthKeyring().key(ISSUER, ml44.jwk.kid, 'ML-DSA-44');
    const lookup = jest.fn(async () => key);
    const verifier = new JWTVerifier({ key: lookup }, {
      ...verifierOptions, algorithms: ['ML-DSA-44', 'ML-DSA-65'],
    });
    await expect(verifier.verify(mlToken('ML-DSA-65'))).rejects.toThrow(InvalidTokenError);
    await expect(verifier.verify(mlToken('ML-DSA-65'))).rejects.toThrow(/does not match the verification key/);
    expect(lookup).toHaveBeenCalledWith(ISSUER, ml65.jwk.kid, 'ML-DSA-65');
  });

  it('row 20: rejects ML-DSA-65 before key lookup by default (JWKS row 22)', async () => {
    const lookup = jest.fn<() => Promise<CryptoKey>>();
    const verifier = new JWTVerifier({ key: lookup }, verifierOptions);
    await expect(verifier.verify(mlToken('ML-DSA-65'))).rejects.toThrow(InvalidTokenError);
    expect(lookup).not.toHaveBeenCalled();
  });

  it('row 21: verifies an ES256 JWT with an opt-in P-256 key', async () => {
    const kid = 'ec';
    serveJwks({ ...ecJwk, kid });
    const keyring = new JWKSOAuthKeyring();
    const verifier = new JWTVerifier(keyring, { ...verifierOptions, algorithms: ['ES256'] });
    await expect(verifier.verify(await signToken('ES256', kid, p256.privateKey))).resolves.toEqual(vectors.claims);
  });

  it('reports a configuration error before lookup on runtimes without ML-DSA WebCrypto', async () => {
    if (nativeMlDsa) {
      const importKey = jest.fn<SubtleCrypto['importKey']>()
        .mockRejectedValue(new TypeError('Unrecognized key format'));
      jest.spyOn(crypto, 'subtle', 'get').mockReturnValue({ importKey } as SubtleCrypto);
    }
    const lookup = jest.fn<() => Promise<CryptoKey>>();
    const verifier = new JWTVerifier({ key: lookup }, { ...verifierOptions, algorithms: ['ML-DSA-65'] });
    await expect(verifier.verify(mlToken('ML-DSA-65'))).rejects.toThrow(ConfigurationError);
    expect(lookup).not.toHaveBeenCalled();
  });
});

describe('JWKS Caching v8', () => {
  nativeIt('row 23b: different verifier allowlists reuse a mixed set with a shared kid', async () => {
    const kid = ml44.jwk.kid;
    const fetch = serveJwks(ml44.jwk, { ...rsaJwk, kid });
    const keyring = new JWKSOAuthKeyring();
    const rsaToken = await signToken('RS256', kid, rsa.privateKey);
    await expect(new JWTVerifier(keyring, verifierOptions).verify(rsaToken)).resolves.toEqual(vectors.claims);
    const verifier = new JWTVerifier(keyring, { ...verifierOptions, algorithms: ['RS256', 'ML-DSA-44'] });
    await expect(verifier.verify(rsaToken)).resolves.toEqual(vectors.claims);
    await expect(verifier.verify(mlToken('ML-DSA-44'))).resolves.toEqual(vectors.claims);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  nativeIt('row 23c: a cached ML-DSA-44 key cannot satisfy an ML-DSA-65 lookup', async () => {
    const fetch = serveJwks(ml44.jwk);
    const keyring = new JWKSOAuthKeyring({ jwksRefetchCooldownMs: 0 });
    await expect(keyring.key(ISSUER, ml44.jwk.kid, 'ML-DSA-44')).resolves.toMatchObject({
      algorithm: { name: 'ML-DSA-44' },
    });
    await expect(keyring.key(ISSUER, ml44.jwk.kid, 'ML-DSA-65')).rejects.toThrow(JWKSKeyNotFoundError);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('row 23d: an ES256 lookup cannot use a P-384 key that omits alg', async () => {
    const { publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']);
    const { alg, ...jwk } = await crypto.subtle.exportKey('jwk', publicKey);
    serveJwks({ ...jwk, kid: 'p384' });
    await expect(new JWKSOAuthKeyring().key(ISSUER, 'p384', 'ES256')).rejects.toThrow(JWKSKeyNotFoundError);
  });

  it.each([
    ['25: malformed pub', { pub: '*' }],
    ['26: unimplemented alg', { alg: 'ML-DSA-999' }],
    ['AKP pub of the wrong size', { pub: 'AQ' }],
    ['AKP with no alg', { alg: undefined }],
    ['AKP with priv', { priv: null }],
  ] as const)('row %s is skipped without losing RSA keys', async (_, overrides) => {
    const fetch = serveJwks({ ...ml65.jwk, ...overrides }, { ...rsaJwk, kid: 'rsa' });
    const keyring = new JWKSOAuthKeyring();
    await expect(keyring.key(ISSUER, 'rsa', 'RS256')).resolves.toMatchObject({
      algorithm: { name: 'RSASSA-PKCS1-v1_5' },
    });
    await expect(keyring.key(ISSUER, ml65.jwk.kid, 'ML-DSA-65')).rejects.toThrow(JWKSKeyNotFoundError);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('shares one concurrent fetch across algorithms and invalidates each cached algorithm', async () => {
    const kid = 'shared';
    const fetch = serveJwks({ ...rsaJwk, kid }, { ...ecJwk, kid });
    const keyring = new JWKSOAuthKeyring();
    const [rs, es] = await Promise.all([
      keyring.key(ISSUER, kid, 'RS256'),
      keyring.key(ISSUER, kid, 'ES256'),
    ]);
    expect(rs.algorithm.name).toBe('RSASSA-PKCS1-v1_5');
    expect(es.algorithm.name).toBe('ECDSA');
    expect(fetch).toHaveBeenCalledTimes(2);
    keyring.invalidate(ISSUER, kid);
    await expect(keyring.key(ISSUER, kid, 'RS256')).resolves.not.toBe(rs);
    await expect(keyring.key(ISSUER, kid, 'ES256')).resolves.not.toBe(es);
    expect(fetch).toHaveBeenCalledTimes(4);
  });
});
