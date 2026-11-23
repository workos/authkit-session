import { base64url } from 'jose';
import { SessionEncryption as IronEncryption } from './ironWebcryptoEncryption.js';
import { SessionEncryptionAdapter } from './sessionEncryption.js';

const testPassword = 'this-is-a-test-password-that-is-32-characters-long!';
const wrongPassword = 'wrong-password-that-is-32-chars!!';
const testData = {
  accessToken: 'test-access-token',
  refreshToken: 'test-refresh-token',
  user: { id: 'test-user', email: 'test@example.com', name: '日本語テスト 🔐' },
};

const modes = ['sealed', 'unsealed'] as const;
const sessionOptions = { password: testPassword };
const pkceOptions = { password: testPassword, ttl: 600 };
const sessionWriteOptions = [sessionOptions, { ...sessionOptions, ttl: 0 }];

function splitSignedCookie(value: string) {
  const [header, payload, signature, extra] = value.split('.');
  if (!header || !payload || !signature || extra !== undefined) {
    throw new Error('Expected a compact JWS');
  }
  return { header, payload, signature };
}

describe('SessionEncryptionAdapter', () => {
  const iron = new IronEncryption();
  const signedWriter = new SessionEncryptionAdapter(iron, { mode: 'unsealed' });

  describe.each([undefined, 'sealed'] as const)(
    'sealed writes (mode %s)',
    mode => {
      const adapter = new SessionEncryptionAdapter(iron, { mode });

      it.each(sessionWriteOptions)(
        'writes a legacy-readable Iron seal with %j',
        async options => {
          const sealed = await adapter.sealData(testData, options);
          expect(sealed).toMatch(/^Fe26\./);
          await expect(iron.unsealData(sealed, options)).resolves.toEqual(
            testData,
          );
        },
      );
    },
  );

  describe('bidirectional migration', () => {
    const sealedWriter = new SessionEncryptionAdapter(iron, { mode: 'sealed' });

    it.each(sessionWriteOptions)(
      'writes signed, readable JSON with %j',
      async options => {
        const signed = await signedWriter.sealData(testData, options);
        const { payload } = splitSignedCookie(signed);
        const json = new TextDecoder().decode(base64url.decode(payload));
        expect(JSON.parse(json)).toEqual(testData);
        await expect(signedWriter.unsealData(signed, options)).resolves.toEqual(
          testData,
        );
        await expect(sealedWriter.unsealData(signed, options)).resolves.toEqual(
          testData,
        );
      },
    );

    it('reads a seal from a legacy writer', async () => {
      const legacy = await iron.sealData(testData, sessionOptions);
      await expect(
        signedWriter.unsealData(legacy, sessionOptions),
      ).resolves.toEqual(testData);
      await expect(
        sealedWriter.unsealData(legacy, sessionOptions),
      ).resolves.toEqual(testData);
    });

    it('reads a seal from the new sealed writer in unsealed mode', async () => {
      const sealed = await sealedWriter.sealData(testData, sessionOptions);
      await expect(
        signedWriter.unsealData(sealed, sessionOptions),
      ).resolves.toEqual(testData);
    });
  });

  describe.each(modes)('cookie integrity (mode %s)', mode => {
    const reader = new SessionEncryptionAdapter(iron, { mode });

    it('rejects unsigned session JSON', async () => {
      await expect(
        reader.unsealData(JSON.stringify(testData), sessionOptions),
      ).rejects.toThrow();
    });

    it('rejects a modified signed payload', async () => {
      const signed = await signedWriter.sealData(testData, sessionOptions);
      const { header, signature } = splitSignedCookie(signed);
      const modified = `${header}.${base64url.encode('{"changed":true}')}.${signature}`;
      await expect(
        reader.unsealData(modified, sessionOptions),
      ).rejects.toThrow();
    });

    it('rejects signed cookies under the wrong password', async () => {
      const signed = await signedWriter.sealData(testData, sessionOptions);
      await expect(
        reader.unsealData(signed, { password: wrongPassword }),
      ).rejects.toThrow();
    });
  });

  describe.each(modes)('PKCE state (mode %s)', mode => {
    const adapter = new SessionEncryptionAdapter(iron, { mode });

    it('writes and reads an Iron seal with positive TTL', async () => {
      const sealed = await adapter.sealData(testData, pkceOptions);
      expect(sealed).toMatch(/^Fe26\./);
      await expect(iron.unsealData(sealed, pkceOptions)).resolves.toEqual(
        testData,
      );
      await expect(adapter.unsealData(sealed, pkceOptions)).resolves.toEqual(
        testData,
      );
    });

    it('rejects unsealed state even if signed', async () => {
      const signed = await signedWriter.sealData(testData, sessionOptions);
      await expect(adapter.unsealData(signed, pkceOptions)).rejects.toThrow();
      await expect(adapter.unsealData('{}', pkceOptions)).rejects.toThrow();
    });

    it('rejects expired sealed state', async () => {
      vi.useFakeTimers();
      try {
        const options = { password: testPassword, ttl: 1 };
        vi.setSystemTime(new Date('2026-01-01T00:00:00.000Z'));
        const sealed = await adapter.sealData(testData, options);
        vi.setSystemTime(new Date('2026-01-01T00:02:00.000Z'));
        await expect(adapter.unsealData(sealed, options)).rejects.toThrow();
      } finally {
        vi.useRealTimers();
      }
    });
  });

  describe('malformed cookies', () => {
    const adapter = new SessionEncryptionAdapter(iron);

    it.each(['', '   ', 'not-json-and-not-iron', 'Fe26.2*garbage*data'])(
      'rejects %j',
      async value => {
        await expect(
          adapter.unsealData(value, sessionOptions),
        ).rejects.toThrow();
      },
    );

    it('rejects an Iron seal with the wrong password', async () => {
      const sealed = await iron.sealData(testData, sessionOptions);
      await expect(
        adapter.unsealData(sealed, { password: wrongPassword }),
      ).rejects.toThrow();
    });
  });
});
