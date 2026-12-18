import type { AuthKitConfig } from '../config/types.js';
import { SessionCookieTooLargeError } from '../errors.js';
import { serializeCookie } from './serializeCookie.js';
import type { CookieOptions, HeadersBag, SessionStorage } from './types.js';

export type { CookieOptions } from './types.js';

/**
 * Largest `Set-Cookie` header, in bytes, written for any one session cookie.
 *
 * Browsers drop a cookie whose name and value together exceed 4096 bytes,
 * without any error the server can see. This leaves the same headroom as the
 * PKCE verifier cookie's limit (`PKCE_MAX_COOKIE_BYTES`), and it is measured
 * the same way: on the whole serialized header, attributes included.
 */
export const SESSION_COOKIE_MAX_BYTES = 3800;

/**
 * Most cookies one session is split across: the session cookie itself and
 * `<cookieName>.1` up to `<cookieName>.<MAX_SESSION_COOKIE_CHUNKS - 1>`.
 *
 * Kept small so the session cookies stay well inside servers' request-header
 * limits (16 KB by default in Node). Must stay below 10, so the chunk count in
 * the first cookie is always one digit.
 */
export const MAX_SESSION_COOKIE_CHUNKS = 3;

/**
 * Prefix of the first cookie's value when a session is split: the value is
 * `chunks:<count>:<first piece>`. A session that fits in one cookie is stored
 * as it always was, with no prefix.
 */
const CHUNK_MARKER = 'chunks:';

type StorageResult<TResponse> = { response?: TResponse; headers?: HeadersBag };

const byteLength = (value: string): number =>
  new TextEncoder().encode(value).byteLength;

/**
 * Combine the results of several `setCookie`/`clearCookie` calls into one.
 * The last response wins (each call was handed the previous one), and every
 * `Set-Cookie` value is kept, in order, as a `string[]`.
 */
function combineResults<TResponse>(
  results: StorageResult<TResponse>[],
): StorageResult<TResponse> {
  let response: TResponse | undefined;
  const cookies: string[] = [];
  const otherHeaders: HeadersBag = {};

  for (const result of results) {
    if (result.response !== undefined) response = result.response;
    for (const [key, value] of Object.entries(result.headers ?? {})) {
      if (key.toLowerCase() === 'set-cookie') {
        cookies.push(...(Array.isArray(value) ? value : [value]));
      } else {
        otherHeaders[key] = value;
      }
    }
  }

  const combined: StorageResult<TResponse> = {};
  if (response !== undefined) combined.response = response;
  if (cookies.length > 0 || Object.keys(otherHeaders).length > 0) {
    combined.headers = {
      ...otherHeaders,
      ...(cookies.length > 0 ? { 'Set-Cookie': cookies } : {}),
    };
  }
  return combined;
}

export abstract class CookieSessionStorage<
  TRequest,
  TResponse,
> implements SessionStorage<TRequest, TResponse> {
  protected cookieName: string;
  protected readonly cookieOptions: CookieOptions;

  constructor(config: AuthKitConfig) {
    // Matches the canonical default in ConfigurationProvider. This fallback
    // only fires when a caller instantiates the class with a config that
    // hasn't been resolved through the provider.
    this.cookieName = config.cookieName ?? 'wos-session';

    const sameSite = config.cookieSameSite ?? 'lax';

    // Infer secure flag from redirectUri protocol
    // sameSite='none' requires secure=true (browser requirement)
    let secure = true;
    if (sameSite.toLowerCase() !== 'none') {
      try {
        const url = new URL(config.redirectUri);
        secure = url.protocol === 'https:';
      } catch {
        // Invalid URL - keep secure=true (safer default)
      }
    }

    this.cookieOptions = {
      path: '/',
      httpOnly: true,
      sameSite,
      secure,
      maxAge: config.cookieMaxAge ?? 60 * 60 * 24 * 400, // 400 days
      domain: config.cookieDomain,
    };
  }

  protected async applyHeaders(
    _response: TResponse | undefined,
    _headers: HeadersBag,
  ): Promise<{ response: TResponse } | void> {
    /* default no-op. Adapters can override if they CAN mutate a native response */
  }

  protected serializeCookie(
    name: string,
    value: string,
    options: CookieOptions,
    flags: { expired?: boolean } = {},
  ): string {
    return serializeCookie(name, value, options, flags);
  }

  /**
   * Read a named cookie from the framework-specific request.
   *
   * Implementations MUST return the URL-decoded value — the inverse of
   * `serializeCookie`'s `encodeURIComponent` on write. Returning the raw
   * on-wire bytes will silently break byte-comparison against the original
   * value (e.g. PKCE state verification) for any seal containing characters
   * that `encodeURIComponent` escapes.
   */
  abstract getCookie(request: TRequest, name: string): Promise<string | null>;

  async setCookie(
    response: TResponse | undefined,
    name: string,
    value: string,
    options: CookieOptions,
  ): Promise<{ response?: TResponse; headers?: HeadersBag }> {
    const header = this.serializeCookie(name, value, options);
    const mutated = await this.applyHeaders(response, { 'Set-Cookie': header });
    return mutated ?? { headers: { 'Set-Cookie': header } };
  }

  async clearCookie(
    response: TResponse | undefined,
    name: string,
    options: CookieOptions,
  ): Promise<{ response?: TResponse; headers?: HeadersBag }> {
    const header = this.serializeCookie(name, '', options, { expired: true });
    const mutated = await this.applyHeaders(response, { 'Set-Cookie': header });
    return mutated ?? { headers: { 'Set-Cookie': header } };
  }

  /**
   * Name of the cookie that holds a session's piece at `index`: the session
   * cookie itself for the first, then `<cookieName>.1`, `<cookieName>.2`, ….
   */
  protected sessionChunkName(index: number): string {
    return index === 0 ? this.cookieName : `${this.cookieName}.${index}`;
  }

  /**
   * Read the session from the request, putting it back together when it was
   * split across several cookies. A session with a piece missing reads as no
   * session, as a missing cookie does.
   */
  async getSession(request: TRequest): Promise<string | null> {
    const first = await this.getCookie(request, this.cookieName);
    if (first === null || !first.startsWith(CHUNK_MARKER)) return first;

    const rest = first.slice(CHUNK_MARKER.length);
    const separator = rest.indexOf(':');
    const count = Number(rest.slice(0, separator));
    if (
      separator === -1 ||
      !Number.isInteger(count) ||
      count < 2 ||
      count > MAX_SESSION_COOKIE_CHUNKS
    ) {
      return null;
    }

    const pieces = [rest.slice(separator + 1)];
    for (let index = 1; index < count; index++) {
      const piece = await this.getCookie(request, this.sessionChunkName(index));
      if (piece === null) return null;
      pieces.push(piece);
    }
    return pieces.join('');
  }

  /**
   * Write the session cookie. A session that fits in one cookie is written as
   * one cookie, exactly as before. A larger one is split across up to
   * `MAX_SESSION_COOKIE_CHUNKS` cookies, each under `SESSION_COOKIE_MAX_BYTES`,
   * and any piece left from an earlier, larger session is cleared.
   *
   * @throws SessionCookieTooLargeError when the session doesn't fit in
   * `MAX_SESSION_COOKIE_CHUNKS` cookies. Nothing is written.
   */
  async saveSession(
    response: TResponse | undefined,
    sessionData: string,
  ): Promise<StorageResult<TResponse>> {
    const single = this.serializeCookie(
      this.cookieName,
      sessionData,
      this.cookieOptions,
    );
    if (byteLength(single) <= SESSION_COOKIE_MAX_BYTES) {
      return this.setCookie(
        response,
        this.cookieName,
        sessionData,
        this.cookieOptions,
      );
    }

    const pieces = this.splitSession(sessionData, byteLength(single));
    const results: StorageResult<TResponse>[] = [];
    let current = response;

    for (let index = 0; index < MAX_SESSION_COOKIE_CHUNKS; index++) {
      const name = this.sessionChunkName(index);
      let result: StorageResult<TResponse>;
      if (index < pieces.length) {
        const value =
          index === 0
            ? `${CHUNK_MARKER}${pieces.length}:${pieces[0]}`
            : pieces[index]!;
        result = await this.setCookie(current, name, value, this.cookieOptions);
      } else {
        result = await this.clearCookie(current, name, this.cookieOptions);
      }
      current = result.response ?? current;
      results.push(result);
    }

    return combineResults(results);
  }

  /**
   * Clear the session cookie and every cookie a split session could use.
   */
  async clearSession(
    response: TResponse | undefined,
  ): Promise<StorageResult<TResponse>> {
    const results: StorageResult<TResponse>[] = [];
    let current = response;

    for (let index = 0; index < MAX_SESSION_COOKIE_CHUNKS; index++) {
      const result = await this.clearCookie(
        current,
        this.sessionChunkName(index),
        this.cookieOptions,
      );
      current = result.response ?? current;
      results.push(result);
    }

    return combineResults(results);
  }

  /**
   * Split a session into pieces whose cookies each fit in
   * `SESSION_COOKIE_MAX_BYTES`. Splits only between code points, so each
   * piece survives `encodeURIComponent` and the pieces join back exactly.
   */
  private splitSession(sessionData: string, totalBytes: number): string[] {
    const pieces: string[] = [];
    let piece = '';
    let pieceBytes = 0;
    let capacity = this.chunkCapacity(0);

    for (const char of sessionData) {
      const charBytes = encodeURIComponent(char).length;
      if (pieceBytes + charBytes > capacity) {
        pieces.push(piece);
        if (pieces.length === MAX_SESSION_COOKIE_CHUNKS) {
          throw new SessionCookieTooLargeError(
            `Session cookie is ${totalBytes} bytes, which doesn't fit in ` +
              `${MAX_SESSION_COOKIE_CHUNKS} cookies of ${SESSION_COOKIE_MAX_BYTES} bytes. ` +
              `The session's access token is too large: reduce the roles, ` +
              `permissions, feature flags or custom claims it carries.`,
          );
        }
        piece = '';
        pieceBytes = 0;
        capacity = this.chunkCapacity(pieces.length);
      }
      piece += char;
      pieceBytes += charBytes;
    }

    pieces.push(piece);
    return pieces;
  }

  /**
   * Bytes of encoded session data the cookie at `index` can hold: the budget
   * less its name, attributes and, on the first, the chunk marker.
   */
  private chunkCapacity(index: number): number {
    const prefix =
      index === 0 ? `${CHUNK_MARKER}${MAX_SESSION_COOKIE_CHUNKS}:` : '';
    const overhead = byteLength(
      this.serializeCookie(
        this.sessionChunkName(index),
        prefix,
        this.cookieOptions,
      ),
    );
    return SESSION_COOKIE_MAX_BYTES - overhead;
  }
}
