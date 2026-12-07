import {
  CookieSessionStorage,
  MAX_SESSION_COOKIE_CHUNKS,
  SESSION_COOKIE_MAX_BYTES,
} from './CookieSessionStorage.js';
import { SessionCookieTooLargeError } from '../errors.js';
import type { HeadersBag } from './types.js';
import type { AuthKitConfig } from '../config/types.js';

// Mock config
const createMockConfig = (
  overrides: Partial<AuthKitConfig> = {},
): AuthKitConfig => ({
  clientId: 'test-client-id',
  apiKey: 'test-api-key',
  redirectUri: 'https://example.com/callback',
  cookiePassword: 'test-password-that-is-32-chars-long!!',
  cookieName: 'wos-session',
  cookieSameSite: 'lax',
  apiHttps: true,
  cookieMaxAge: 60 * 60 * 24 * 400,
  cookieDomain: undefined,
  ...overrides,
});

const setCookies = (headers: HeadersBag | undefined): string[] => {
  const value = headers?.['Set-Cookie'];
  if (value === undefined) return [];
  return Array.isArray(value) ? value : [value];
};

// A sealed-session-like value: base64url with iron's separators.
const sessionOfLength = (length: number, seed = 'a'): string => {
  const alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_*~';
  let value = 'Fe26.2*';
  for (let i = 0; value.length < length; i++) {
    value += alphabet[(i * 7 + seed.charCodeAt(0)) % alphabet.length];
  }
  return value;
};

// Concrete implementation for testing the abstract class
class TestCookieSessionStorage extends CookieSessionStorage<string, string> {
  async getCookie(_request: string, _name: string): Promise<string | null> {
    return null;
  }
}

describe('CookieSessionStorage', () => {
  describe('constructor', () => {
    it('sets default cookie configuration', () => {
      const storage = new TestCookieSessionStorage(createMockConfig());

      expect(storage['cookieName']).toBe('wos-session');
      expect(storage['cookieOptions']).toEqual({
        path: '/',
        httpOnly: true,
        sameSite: 'lax',
        secure: true,
        maxAge: 60 * 60 * 24 * 400,
        domain: undefined,
      });
    });

    it('uses custom cookie name from config', () => {
      const config = createMockConfig({ cookieName: 'custom-session' });
      const storage = new TestCookieSessionStorage(config);

      expect(storage['cookieName']).toBe('custom-session');
    });

    it('uses custom sameSite setting', () => {
      const config = createMockConfig({ cookieSameSite: 'strict' });
      const storage = new TestCookieSessionStorage(config);

      expect(storage['cookieOptions'].sameSite).toBe('strict');
    });

    it('infers secure=false from http redirectUri', () => {
      const config = createMockConfig({
        redirectUri: 'http://localhost:3000/callback',
      });
      const storage = new TestCookieSessionStorage(config);

      expect(storage['cookieOptions'].secure).toBe(false);
    });

    it('infers secure=true from https redirectUri', () => {
      const config = createMockConfig({
        redirectUri: 'https://example.com/callback',
      });
      const storage = new TestCookieSessionStorage(config);

      expect(storage['cookieOptions'].secure).toBe(true);
    });

    it('forces secure=true when sameSite is none', () => {
      const config = createMockConfig({
        cookieSameSite: 'none',
        redirectUri: 'http://localhost:3000/callback',
      });
      const storage = new TestCookieSessionStorage(config);

      expect(storage['cookieOptions'].secure).toBe(true);
    });

    it('uses custom max age', () => {
      const customMaxAge = 60 * 60 * 24; // 1 day
      const config = createMockConfig({ cookieMaxAge: customMaxAge });
      const storage = new TestCookieSessionStorage(config);

      expect(storage['cookieOptions'].maxAge).toBe(customMaxAge);
    });

    it('sets custom cookie domain', () => {
      const config = createMockConfig({ cookieDomain: '.example.com' });
      const storage = new TestCookieSessionStorage(config);

      expect(storage['cookieOptions'].domain).toBe('.example.com');
    });
  });

  describe('abstract methods', () => {
    it('implements SessionStorage interface', () => {
      const storage = new TestCookieSessionStorage(createMockConfig());

      expect(typeof storage.getSession).toBe('function');
      expect(typeof storage.saveSession).toBe('function');
      expect(typeof storage.clearSession).toBe('function');
    });

    it('concrete implementation works', async () => {
      const storage = new TestCookieSessionStorage(createMockConfig());

      const session = await storage.getSession('request');
      expect(session).toBeNull();

      const savedResult = await storage.saveSession(undefined, 'session-data');
      expect(savedResult).toHaveProperty('headers');
      expect(savedResult.headers).toHaveProperty('Set-Cookie');

      const clearedResult = await storage.clearSession('response');
      expect(clearedResult).toHaveProperty('headers');
      expect(clearedResult.headers).toHaveProperty('Set-Cookie');
    });
  });

  describe('serializeCookie', () => {
    it('capitalizes SameSite values for Safari compatibility', async () => {
      const testCases = [
        { input: 'lax' as const, expected: 'SameSite=Lax' },
        { input: 'strict' as const, expected: 'SameSite=Strict' },
        { input: 'none' as const, expected: 'SameSite=None' },
      ];

      for (const { input, expected } of testCases) {
        const config = createMockConfig({ cookieSameSite: input });
        const storage = new TestCookieSessionStorage(config);
        const result = await storage.saveSession(undefined, 'test-data');
        expect(result.headers?.['Set-Cookie']).toContain(expected);
      }
    });
  });

  describe('generic cookie primitives', () => {
    it('setCookie emits a Set-Cookie with the passed name, value, and options', async () => {
      const storage = new TestCookieSessionStorage(createMockConfig());

      const result = await storage.setCookie(undefined, 'foo', 'bar', {
        path: '/x',
        maxAge: 60,
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
      });

      const header = result.headers?.['Set-Cookie'];
      expect(header).toContain('foo=bar');
      expect(header).toContain('Path=/x');
      expect(header).toContain('Max-Age=60');
      expect(header).toContain('HttpOnly');
      expect(header).toContain('Secure');
      expect(header).toContain('SameSite=Lax');
    });

    it('clearCookie emits Max-Age=0 with empty value', async () => {
      const storage = new TestCookieSessionStorage(createMockConfig());

      const result = await storage.clearCookie(undefined, 'foo', {
        path: '/x',
      });

      const header = result.headers?.['Set-Cookie'] as string;
      expect(header).toContain('foo=;');
      expect(header).toContain('Max-Age=0');
    });

    it('getCookie is abstract — subclass must implement it', async () => {
      const storage = new TestCookieSessionStorage(createMockConfig());

      const value = await storage.getCookie('request', 'anything');
      expect(value).toBeNull();
    });

    it('getSession wraps getCookie with the configured cookie name', async () => {
      class CapturingStorage extends CookieSessionStorage<string, string> {
        captured?: { name: string };
        async getCookie(_req: string, name: string): Promise<string | null> {
          this.captured = { name };
          return 'stored-value';
        }
      }
      const storage = new CapturingStorage(
        createMockConfig({ cookieName: 'my-session' }),
      );

      const value = await storage.getSession('request');

      expect(storage.captured).toEqual({ name: 'my-session' });
      expect(value).toBe('stored-value');
    });

    it('saveSession and setCookie produce identical headers for the session cookie', async () => {
      const config = createMockConfig();
      const storage = new TestCookieSessionStorage(config);

      const saved = await storage.saveSession(undefined, 'data');
      const explicit = await storage.setCookie(
        undefined,
        storage['cookieName'],
        'data',
        storage['cookieOptions'],
      );

      expect(saved.headers?.['Set-Cookie']).toBe(
        explicit.headers?.['Set-Cookie'],
      );
    });
  });

  describe('session cookie chunking', () => {
    type Jar = Map<string, string>;

    // Reads cookies from a jar, as a browser would send them back.
    class JarStorage extends CookieSessionStorage<Jar, string> {
      async getCookie(jar: Jar, name: string): Promise<string | null> {
        return jar.get(name) ?? null;
      }
    }

    // Applies Set-Cookie headers to a jar the way a browser does: a cookie
    // over 4096 bytes of name and value is dropped, Max-Age=0 deletes.
    const applyToJar = (jar: Jar, headers: HeadersBag | undefined): Jar => {
      for (const header of setCookies(headers)) {
        const pair = header.split(';')[0]!;
        const name = pair.slice(0, pair.indexOf('='));
        const value = pair.slice(pair.indexOf('=') + 1);
        if (pair.length > 4096) continue;
        if (/Max-Age=0(;|$)/.test(header)) jar.delete(name);
        else jar.set(name, decodeURIComponent(value));
      }
      return jar;
    };

    it('writes a session that fits as one cookie, unchanged', async () => {
      const storage = new JarStorage(createMockConfig());
      const session = sessionOfLength(3000);

      const result = await storage.saveSession(undefined, session);

      expect(result.headers?.['Set-Cookie']).toBe(
        storage['serializeCookie'](
          'wos-session',
          session,
          storage['cookieOptions'],
        ),
      );
    });

    it('splits a session over the limit into cookies that each fit', async () => {
      const storage = new JarStorage(createMockConfig());
      const session = sessionOfLength(6000);

      const result = await storage.saveSession(undefined, session);
      const headers = setCookies(result.headers);

      expect(headers).toHaveLength(MAX_SESSION_COOKIE_CHUNKS);
      expect(headers[0]).toMatch(/^wos-session=chunks%3A2%3AFe26\.2/);
      expect(headers[1]).toMatch(/^wos-session\.1=/);
      expect(headers[2]).toMatch(/^wos-session\.2=;.*Max-Age=0/);
      for (const header of headers) {
        expect(new TextEncoder().encode(header).byteLength).toBeLessThanOrEqual(
          SESSION_COOKIE_MAX_BYTES,
        );
      }
    });

    it('reads a split session back exactly', async () => {
      const storage = new JarStorage(createMockConfig());
      const session = sessionOfLength(9000);

      const jar = applyToJar(
        new Map(),
        (await storage.saveSession(undefined, session)).headers,
      );

      expect(jar.size).toBe(3);
      expect(await storage.getSession(jar)).toBe(session);
    });

    it('splits between code points, so encoded characters survive', async () => {
      const storage = new JarStorage(createMockConfig());
      const session = 'é😀/='.repeat(300);

      const jar = applyToJar(
        new Map(),
        (await storage.saveSession(undefined, session)).headers,
      );

      expect(jar.size).toBeGreaterThan(1);
      expect(await storage.getSession(jar)).toBe(session);
    });

    it('reads a split session with a piece missing as no session', async () => {
      const storage = new JarStorage(createMockConfig());
      const jar = applyToJar(
        new Map(),
        (await storage.saveSession(undefined, sessionOfLength(6000))).headers,
      );

      jar.delete('wos-session.1');

      expect(await storage.getSession(jar)).toBeNull();
    });

    it.each([
      'chunks:',
      'chunks:x:abc',
      'chunks:1:abc',
      `chunks:${MAX_SESSION_COOKIE_CHUNKS + 1}:abc`,
    ])('reads a malformed chunk marker %j as no session', async first => {
      const storage = new JarStorage(createMockConfig());
      const jar: Jar = new Map([
        ['wos-session', first],
        ['wos-session.1', 'b'],
        ['wos-session.2', 'c'],
        ['wos-session.3', 'd'],
      ]);

      expect(await storage.getSession(jar)).toBeNull();
    });

    it('clears pieces an earlier, larger session left behind', async () => {
      const storage = new JarStorage(createMockConfig());
      const jar = applyToJar(
        new Map(),
        (await storage.saveSession(undefined, sessionOfLength(9000))).headers,
      );
      expect(jar.has('wos-session.2')).toBe(true);

      const smaller = sessionOfLength(6000, 'b');
      applyToJar(jar, (await storage.saveSession(undefined, smaller)).headers);

      expect(jar.has('wos-session.2')).toBe(false);
      expect(await storage.getSession(jar)).toBe(smaller);
    });

    it('ignores leftover pieces once the session fits in one cookie', async () => {
      const storage = new JarStorage(createMockConfig());
      const jar = applyToJar(
        new Map(),
        (await storage.saveSession(undefined, sessionOfLength(6000))).headers,
      );

      const small = sessionOfLength(1000, 'c');
      applyToJar(jar, (await storage.saveSession(undefined, small)).headers);

      expect(await storage.getSession(jar)).toBe(small);
    });

    it('clearSession clears every piece', async () => {
      const storage = new JarStorage(createMockConfig());
      const jar = applyToJar(
        new Map(),
        (await storage.saveSession(undefined, sessionOfLength(9000))).headers,
      );

      const result = await storage.clearSession(undefined);
      applyToJar(jar, result.headers);

      expect(setCookies(result.headers)).toHaveLength(
        MAX_SESSION_COOKIE_CHUNKS,
      );
      expect(jar.size).toBe(0);
      expect(await storage.getSession(jar)).toBeNull();
    });

    it('throws SessionCookieTooLargeError, writing nothing, when even the pieces would not fit', async () => {
      const setCookie = vi.fn();
      class SpyStorage extends JarStorage {
        override setCookie(
          ...args: Parameters<JarStorage['setCookie']>
        ): ReturnType<JarStorage['setCookie']> {
          setCookie(...args);
          return super.setCookie(...args);
        }
      }
      const storage = new SpyStorage(createMockConfig());

      await expect(
        storage.saveSession(
          undefined,
          sessionOfLength(SESSION_COOKIE_MAX_BYTES * MAX_SESSION_COOKIE_CHUNKS),
        ),
      ).rejects.toThrow(SessionCookieTooLargeError);
      expect(setCookie).not.toHaveBeenCalled();
    });

    it('hands each cookie to applyHeaders in turn, passing the response along', async () => {
      const seen: { response: string | undefined; cookie: string }[] = [];
      class MutatingStorage extends CookieSessionStorage<Jar, string> {
        async getCookie(): Promise<string | null> {
          return null;
        }
        protected override async applyHeaders(
          response: string | undefined,
          headers: HeadersBag,
        ): Promise<{ response: string }> {
          const cookie = headers['Set-Cookie'] as string;
          seen.push({ response, cookie });
          return { response: `${response ?? ''}|${cookie.split('=')[0]}` };
        }
      }
      const storage = new MutatingStorage(createMockConfig());

      const result = await storage.saveSession('res', sessionOfLength(6000));

      expect(seen.map(s => s.response)).toEqual([
        'res',
        'res|wos-session',
        'res|wos-session|wos-session.1',
      ]);
      expect(result).toEqual({
        response: 'res|wos-session|wos-session.1|wos-session.2',
      });
    });
  });
});
