import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';
import { AuthKitCore } from './AuthKitCore.js';
import { TokenManager } from './session/TokenManager.js';

type KeyEntry = {
  alg: string;
  kid: string;
  privateKey: CryptoKey;
  jwk: JWK;
};

const RSA_KEY_SIZES = [2048, 3072, 4096] as const;

describe('JWT algorithm verification against mixed JWKS', () => {
  let server: http.Server;
  let core: AuthKitCore;
  let tokenManager: TokenManager;
  let legacyCore: AuthKitCore;
  let legacyTokenManager: TokenManager;
  const entries = new Map<string, KeyEntry>();
  const rsaSizeKeys = new Map<number, KeyEntry>();
  let rsaNoAlgKey: KeyEntry;
  let mlDsaEntry: KeyEntry | undefined;

  // The timeout gives time to make the 3072-bit and 4096-bit RSA keys on a slow machine.
  beforeAll(async () => {
    // RS256 keys of 2048, 3072 and 4096 bits. The JWKS has all of them at the
    // same time, as it has the old key and the new key when an environment
    // moves to a larger RSA key.
    for (const bits of RSA_KEY_SIZES) {
      const kid = `kid-rs256-${bits}`;
      const { privateKey, publicKey } = await generateKeyPair('RS256', {
        modulusLength: bits,
      });
      const jwk: JWK = {
        ...(await exportJWK(publicKey)),
        kid,
        alg: 'RS256',
        use: 'sig',
      };
      rsaSizeKeys.set(bits, { alg: 'RS256', kid, privateKey, jwk });
    }

    const specs: Array<{ alg: string; kid: string }> = [
      { alg: 'RS256', kid: 'kid-rs256' },
      { alg: 'ES256', kid: 'kid-es256' },
      { alg: 'ES384', kid: 'kid-es384' },
      { alg: 'ES512', kid: 'kid-es512' },
      { alg: 'EdDSA', kid: 'kid-eddsa' },
      { alg: 'Ed25519', kid: 'kid-ed25519' },
    ];

    for (const { alg, kid } of specs) {
      const { privateKey, publicKey } = await generateKeyPair(alg);
      const jwk: JWK = {
        ...(await exportJWK(publicKey)),
        kid,
        alg,
        use: 'sig',
      };
      entries.set(alg, { alg, kid, privateKey, jwk });
    }

    // RSA key without alg: there is no algorithm allowlist, so a PS256 token from this key verifies.
    const rsaNoAlg = await generateKeyPair('PS256');
    rsaNoAlgKey = {
      alg: 'PS256',
      kid: 'kid-rsa-no-alg',
      privateKey: rsaNoAlg.privateKey,
      jwk: {
        ...(await exportJWK(rsaNoAlg.publicKey)),
        kid: 'kid-rsa-no-alg',
        use: 'sig',
      },
    };

    try {
      const mlDsa = await generateKeyPair('ML-DSA-65');
      mlDsaEntry = {
        alg: 'ML-DSA-65',
        kid: 'kid-ml-dsa-65',
        privateKey: mlDsa.privateKey,
        jwk: {
          ...(await exportJWK(mlDsa.publicKey)),
          kid: 'kid-ml-dsa-65',
          alg: 'ML-DSA-65',
          use: 'sig',
        },
      };
    } catch {
      // Runtime WebCrypto does not support ML-DSA-65 (e.g., Node 20/22); synthetic PQ key still tests tolerance.
    }

    const rs256OnlyKeys: JWK[] = [entries.get('RS256')!.jwk];
    const jwksKeys: JWK[] = [
      ...Array.from(entries.values(), e => e.jwk),
      ...Array.from(rsaSizeKeys.values(), e => e.jwk),
      rsaNoAlgKey.jwk,
      // The same RSA key pinned to RS256 by its JWK `alg`.
      { ...rsaNoAlgKey.jwk, kid: 'kid-rsa-pinned-rs256', alg: 'RS256' },
      {
        kty: 'AKP',
        alg: 'ML-DSA-87',
        kid: 'kid-future-pq',
        use: 'sig',
        pub: 'AAAA',
      } as JWK,
      ...(mlDsaEntry ? [mlDsaEntry.jwk] : []),
    ];

    server = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      const keys =
        req.url === '/sso/jwks/legacy-client-id' ? rs256OnlyKeys : jwksKeys;
      res.end(JSON.stringify({ keys }));
    });

    const port = await new Promise<number>(resolve => {
      server.listen(0, '127.0.0.1', () =>
        resolve((server.address() as AddressInfo).port),
      );
    });

    const jwksUrl = `http://127.0.0.1:${port}/sso/jwks/test-client-id`;
    const mockClient = {
      userManagement: { getJwksUrl: () => jwksUrl },
    };
    const mockEncryption = {
      sealData: async () => 'sealed',
      unsealData: async () => ({}),
    };

    core = new AuthKitCore(
      {
        cookiePassword: 'test-password-that-is-32-chars-long!!',
        clientId: 'test-client-id',
      } as any,
      mockClient as any,
      mockEncryption as any,
    );
    tokenManager = new TokenManager('test-client-id', mockClient as any);

    const legacyClient = {
      userManagement: {
        getJwksUrl: () => `http://127.0.0.1:${port}/sso/jwks/legacy-client-id`,
      },
    };
    legacyCore = new AuthKitCore(
      {
        cookiePassword: 'test-password-that-is-32-chars-long!!',
        clientId: 'legacy-client-id',
      } as any,
      legacyClient as any,
      mockEncryption as any,
    );
    legacyTokenManager = new TokenManager(
      'legacy-client-id',
      legacyClient as any,
    );
  }, 60_000);

  afterAll(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()));
  });

  async function signUserToken(alg: string, kid: string, key: CryptoKey) {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({ sid: 'session_123', auth_time: now })
      .setProtectedHeader({ alg, kid })
      .setSubject('user_123')
      .setIssuedAt(now)
      .setExpirationTime(now + 3600)
      .sign(key);
  }

  it('remains backwards compatible with a legacy RS256-only JWKS', async () => {
    const rs256 = entries.get('RS256')!;
    const token = await signUserToken(rs256.alg, rs256.kid, rs256.privateKey);

    await expect(legacyCore.verifyToken(token)).resolves.toBe(true);
    await expect(legacyTokenManager.verifyToken(token)).resolves.toBe(true);
  });

  it.each(['RS256', 'ES256', 'ES384', 'ES512', 'EdDSA', 'Ed25519'])(
    'accepts %s tokens against a mixed JWKS in AuthKitCore and TokenManager',
    async alg => {
      const entry = entries.get(alg)!;
      const token = await signUserToken(entry.alg, entry.kid, entry.privateKey);

      await expect(core.verifyToken(token)).resolves.toBe(true);
      await expect(tokenManager.verifyToken(token)).resolves.toBe(true);
    },
  );

  it.each(RSA_KEY_SIZES)(
    'accepts an RS256 token signed by a %i-bit RSA key in AuthKitCore and TokenManager',
    async bits => {
      const entry = rsaSizeKeys.get(bits)!;
      // The modulus in the JWKS has the size under test, not the 2048-bit default of jose.
      expect(Buffer.from(entry.jwk.n!, 'base64url').length * 8).toBe(bits);

      const token = await signUserToken(entry.alg, entry.kid, entry.privateKey);

      await expect(core.verifyToken(token)).resolves.toBe(true);
      await expect(tokenManager.verifyToken(token)).resolves.toBe(true);
    },
  );

  it.each(RSA_KEY_SIZES)(
    'rejects an RS256 token of a %i-bit RSA key when the signature changes',
    async bits => {
      const entry = rsaSizeKeys.get(bits)!;
      const token = await signUserToken(entry.alg, entry.kid, entry.privateKey);
      const [header, payload, signature] = token.split('.');
      const changedToken = `${header}.${payload}.${signature![0] === 'A' ? 'B' : 'A'}${signature!.slice(1)}`;

      await expect(core.verifyToken(changedToken)).resolves.toBe(false);
      await expect(tokenManager.verifyToken(changedToken)).resolves.toBe(false);
    },
  );

  it('accepts ML-DSA-65 tokens when supported by runtime WebCrypto', async ctx => {
    if (!mlDsaEntry) {
      // Report as skipped (Node 20/22 have no ML-DSA) instead of passing with no assertion.
      ctx.skip();
      return;
    }
    const token = await signUserToken(
      mlDsaEntry.alg,
      mlDsaEntry.kid,
      mlDsaEntry.privateKey,
    );

    await expect(core.verifyToken(token)).resolves.toBe(true);
    await expect(tokenManager.verifyToken(token)).resolves.toBe(true);
  });

  it('accepts PS256 tokens signed by an RSA JWK without alg', async () => {
    const token = await signUserToken(
      rsaNoAlgKey.alg,
      rsaNoAlgKey.kid,
      rsaNoAlgKey.privateKey,
    );

    await expect(core.verifyToken(token)).resolves.toBe(true);
    await expect(tokenManager.verifyToken(token)).resolves.toBe(true);
  });

  it('rejects a PS256 token when the matching RSA JWK pins alg to RS256', async () => {
    // A JWK's `alg` pins the key to one algorithm (ERR_JWKS_NO_MATCHING_KEY),
    // which lets WorkOS restrict algorithms per key without an SDK allowlist.
    const token = await signUserToken(
      'PS256',
      'kid-rsa-pinned-rs256',
      rsaNoAlgKey.privateKey,
    );

    await expect(core.verifyToken(token)).resolves.toBe(false);
    await expect(tokenManager.verifyToken(token)).resolves.toBe(false);
  });

  it('rejects alg:none and HS256 tokens', async () => {
    const now = Math.floor(Date.now() / 1000);
    const noneToken =
      Buffer.from(JSON.stringify({ alg: 'none', kid: 'kid-rs256' })).toString(
        'base64url',
      ) +
      '.' +
      Buffer.from(
        JSON.stringify({
          sub: 'user_123',
          sid: 'session_123',
          auth_time: now,
          exp: now + 3600,
        }),
      ).toString('base64url') +
      '.';
    const hsToken = await new SignJWT({ sid: 'session_123', auth_time: now })
      .setProtectedHeader({ alg: 'HS256', kid: 'kid-rs256' })
      .setSubject('user_123')
      .setIssuedAt(now)
      .setExpirationTime(now + 3600)
      .sign(new TextEncoder().encode('super-secret-hmac-key-for-testing-only'));

    await expect(core.verifyToken(noneToken)).resolves.toBe(false);
    await expect(tokenManager.verifyToken(noneToken)).resolves.toBe(false);
    await expect(core.verifyToken(hsToken)).resolves.toBe(false);
    await expect(tokenManager.verifyToken(hsToken)).resolves.toBe(false);
  });
});
