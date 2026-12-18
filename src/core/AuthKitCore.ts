import {
  RateLimitExceededException,
  type Impersonator,
  type User,
  type WorkOS,
} from '@workos-inc/node';
import {
  createRemoteJWKSet,
  decodeJwt,
  jwtVerify,
  type JWTPayload,
} from 'jose';
import { constantTimeEqual, once } from '../utils.js';
import type { AuthKitConfig } from './config/types.js';
import {
  OAuthStateMismatchError,
  PKCECookieMissingError,
  SessionEncryptionError,
  TokenRefreshError,
} from './errors.js';
import { type PKCEState, unsealState } from './pkce/state.js';
import type {
  BaseTokenClaims,
  CustomClaims,
  Session,
  SessionEncryption,
} from './session/types.js';

const toDate = (value: unknown) =>
  value == null ? value : new Date(value as string | Date);

type RefreshResult = {
  accessToken: string;
  refreshToken: string;
  user: User;
  impersonator: Impersonator | undefined;
};

/**
 * AuthKitCore provides pure business logic for authentication operations.
 *
 * This class contains no framework-specific code - all methods are pure functions
 * that take data in and return data out. No TRequest/TResponse generics here.
 *
 * Responsibilities:
 * - Token validation (JWT verification against JWKS)
 * - Token claims parsing
 * - Session encryption/decryption
 * - Token refresh (calling WorkOS API)
 * - Session validation orchestration
 */
export class AuthKitCore {
  private config: AuthKitConfig;
  private client: WorkOS;
  private encryption: SessionEncryption;
  private clientId: string;
  private inflightRefreshes = new Map<string, Promise<RefreshResult>>();

  constructor(
    config: AuthKitConfig,
    client: WorkOS,
    encryption: SessionEncryption,
  ) {
    this.config = config;
    this.client = client;
    this.encryption = encryption;
    this.clientId = config.clientId;
  }

  /**
   * JWKS public key fetcher - cached for performance
   */
  private readonly getPublicKey = once(() =>
    createRemoteJWKSet(
      new URL(this.client.userManagement.getJwksUrl(this.clientId)),
    ),
  );

  /**
   * Verify a JWT access token against WorkOS JWKS.
   * The `iss` claim is only validated when `config.issuer` is set.
   *
   * @param token - The JWT access token to verify
   * @returns true if valid, false otherwise
   */
  async verifyToken(token: string): Promise<boolean> {
    const issuer = this.config.issuer;
    try {
      // No `algorithms` allowlist: see TokenManager.verifyToken.
      const { payload } = await jwtVerify(
        token,
        this.getPublicKey(),
        issuer ? { issuer } : undefined,
      );
      return isUserAccessTokenPayload(payload);
    } catch {
      return false;
    }
  }

  /**
   * Check if a token is expiring soon.
   *
   * @param token - The JWT access token
   * @param buffer - How many seconds before expiry to consider "expiring" (default: 60)
   * @returns true if token expires within buffer period
   */
  isTokenExpiring(token: string, buffer: number = 10): boolean {
    const expiryTime = this.getTokenExpiryTime(token);
    if (!expiryTime) {
      return false;
    }

    const currentTime = Math.floor(Date.now() / 1000);
    return expiryTime - currentTime <= buffer;
  }

  /**
   * Get the expiry time from a token's claims.
   *
   * @param token - The JWT access token
   * @returns Unix timestamp of expiry, or null if not present
   */
  private getTokenExpiryTime(token: string): number | undefined {
    const claims = this.parseTokenClaims(token);
    return claims.exp;
  }

  /**
   * Parse JWT claims from an access token.
   *
   * @param token - The JWT access token
   * @returns Decoded token claims
   * @throws Error if token is invalid
   */
  parseTokenClaims<TCustomClaims = CustomClaims>(
    token: string,
  ): BaseTokenClaims & TCustomClaims {
    try {
      return decodeJwt<BaseTokenClaims & TCustomClaims>(token);
    } catch (cause) {
      throw new Error('Invalid token', { cause });
    }
  }

  /**
   * Encrypt a session object into a string suitable for cookie storage.
   *
   * @param session - The session to encrypt
   * @returns Encrypted session string
   * @throws SessionEncryptionError if encryption fails
   */
  async encryptSession(session: Session): Promise<string> {
    try {
      const encryptedSession = await this.encryption.sealData(session, {
        password: this.config.cookiePassword,
        ttl: 0,
      });
      return encryptedSession;
    } catch (error) {
      throw new SessionEncryptionError('Failed to encrypt session', error);
    }
  }

  /**
   * Decrypt an encrypted session string back into a session object.
   *
   * @param encryptedSession - The encrypted session string
   * @returns Decrypted session object
   * @throws SessionEncryptionError if decryption fails
   */
  async decryptSession(encryptedSession: string): Promise<Session> {
    try {
      const session = await this.encryption.unsealData<Session>(
        encryptedSession,
        { password: this.config.cookiePassword },
      );

      if (!isSessionLike(session)) {
        throw new Error('Decoded value is not a valid Session object');
      }

      return this.reviveUserTimestamps(session);
    } catch (error) {
      if (error instanceof SessionEncryptionError) {
        throw error;
      }
      throw new SessionEncryptionError('Failed to decrypt session', error);
    }
  }

  /**
   * `@workos-inc/node` >= 12 types `User` timestamps as `Date`, but a sealed
   * session stores them as ISO strings. With that SDK installed, turn them back
   * into `Date`s. Earlier SDKs type them as strings, so leave those as is.
   */
  private reviveUserTimestamps(session: Session): Session {
    const sdkMajorVersion = Number.parseInt(this.client.version, 10);
    if (!(sdkMajorVersion >= 12) || !session?.user) {
      return session;
    }

    const user = session.user as unknown as Record<string, unknown>;
    return {
      ...session,
      user: {
        ...user,
        createdAt: toDate(user.createdAt),
        updatedAt: toDate(user.updatedAt),
        lastSignInAt: toDate(user.lastSignInAt),
      } as unknown as User,
    };
  }

  /**
   * Verify the OAuth callback state against the PKCE verifier cookie and
   * return the unsealed state blob.
   *
   * Core owns encryption, so verification lives here rather than on
   * AuthService. Byte-compares the query-string `state` against the cookie
   * value BEFORE attempting to decrypt — smaller crypto attack surface and
   * no decryption cost on obvious mismatches.
   *
   * @throws {OAuthStateMismatchError} state missing or does not match cookie
   * @throws {PKCECookieMissingError} cookie not sent — typically a proxy or
   *   Set-Cookie propagation issue on the adapter's callback path
   * @throws {SessionEncryptionError} seal tampered, wrong password, TTL expired,
   *   or schema mismatch on the unsealed payload
   */
  async verifyCallbackState(params: {
    stateFromUrl: string | undefined;
    cookieValue: string | undefined;
  }): Promise<PKCEState> {
    const { stateFromUrl, cookieValue } = params;

    if (!stateFromUrl) {
      throw new OAuthStateMismatchError(
        'Missing state parameter from callback URL',
      );
    }
    if (!cookieValue) {
      throw new PKCECookieMissingError(
        'Sign-in session could not be verified. Please try signing in again.',
      );
    }
    const encoder = new TextEncoder();
    const urlBytes = encoder.encode(stateFromUrl);
    const cookieBytes = encoder.encode(cookieValue);
    if (!constantTimeEqual(urlBytes, cookieBytes)) {
      throw new OAuthStateMismatchError('OAuth state mismatch');
    }

    return unsealState(
      this.encryption,
      this.config.cookiePassword,
      cookieValue,
    );
  }

  /**
   * Refresh tokens using WorkOS API.
   *
   * @param refreshToken - The refresh token
   * @param organizationId - Optional organization ID to switch to
   * @param context - Optional context for error reporting (userId, sessionId)
   * @returns New access token, refresh token, user, and impersonator
   * @throws TokenRefreshError if refresh fails
   */
  async refreshTokens(
    refreshToken: string,
    organizationId?: string,
    context?: { userId?: string; sessionId?: string },
  ): Promise<RefreshResult> {
    const key = `${refreshToken}\0${organizationId ?? ''}`;
    const existing = this.inflightRefreshes.get(key);
    if (existing) return existing;

    const cleanup = () => {
      this.inflightRefreshes.delete(key);
    };
    const promise = (async () => {
      const attempt = async () => {
        const result =
          await this.client.userManagement.authenticateWithRefreshToken({
            refreshToken,
            clientId: this.clientId,
            organizationId,
          });
        return {
          accessToken: result.accessToken,
          refreshToken: result.refreshToken,
          user: result.user,
          impersonator: result.impersonator,
        };
      };

      try {
        return await attempt();
      } catch (error) {
        if (error instanceof RateLimitExceededException) {
          const raw = error.retryAfter;
          const delaySec =
            typeof raw === 'number' && Number.isFinite(raw) && raw > 0
              ? Math.max(1, Math.min(raw, 10))
              : 1;
          await new Promise(r => setTimeout(r, delaySec * 1000));
          try {
            return await attempt();
          } catch (retryError) {
            if (retryError instanceof Error && !retryError.cause) {
              retryError.cause = error;
            }
            throw new TokenRefreshError(
              'Failed to refresh tokens after rate-limit retry',
              retryError,
              context,
            );
          }
        }
        throw new TokenRefreshError('Failed to refresh tokens', error, context);
      }
    })();

    this.inflightRefreshes.set(key, promise);
    promise.then(cleanup, cleanup);
    return promise;
  }

  /**
   * Validate a session and refresh if needed.
   *
   * Only refreshes when token is invalid (expired) or force is true.
   *
   * @param session - The current session with access and refresh tokens
   * @param options - Optional settings
   * @param options.force - Force refresh even if token is valid (for org switching)
   * @param options.organizationId - Organization ID to switch to during refresh
   * @returns Validation result with refreshed session if needed
   * @throws TokenRefreshError if refresh fails
   */
  async validateAndRefresh<TCustomClaims = CustomClaims>(
    session: Session,
    options?: { force?: boolean; organizationId?: string },
  ): Promise<{
    valid: boolean;
    refreshed: boolean;
    session: Session;
    claims: BaseTokenClaims & TCustomClaims;
  }> {
    const { accessToken } = session;
    const { force = false, organizationId: explicitOrgId } = options ?? {};

    const isValid = await this.verifyToken(accessToken);

    // Return early if token is valid and not forced
    if (isValid && !force) {
      const claims = this.parseTokenClaims<TCustomClaims>(accessToken);
      return { valid: true, refreshed: false, session, claims };
    }

    // Determine organization ID: explicit > extracted from token
    let organizationId = explicitOrgId;
    if (!organizationId && isValid) {
      try {
        const oldClaims = this.parseTokenClaims(accessToken);
        organizationId = oldClaims.org_id;
      } catch {
        // Token parsing failed - refresh without org context
      }
    }

    // Extract session ID for error context (works on expired tokens too)
    let sessionId: string | undefined;
    try {
      sessionId = this.parseTokenClaims(accessToken).sid;
    } catch {
      // Token parsing failed - continue without session context
    }

    const newSession = await this.refreshTokens(
      session.refreshToken,
      organizationId,
      { userId: session.user?.id, sessionId },
    );
    const newClaims = this.parseTokenClaims<TCustomClaims>(
      newSession.accessToken,
    );
    return {
      valid: true,
      refreshed: true,
      session: newSession,
      claims: newClaims,
    };
  }
}

// Other token types signed by the same environment key (agent and widget
// tokens) must not authenticate a session cookie.
function isUserAccessTokenPayload(payload: JWTPayload): boolean {
  return (
    typeof payload.sid === 'string' &&
    typeof payload.auth_time === 'number' &&
    (payload.sub_profile === undefined || payload.sub_profile === 'user') &&
    payload.sub_type === undefined
  );
}

function isSessionLike(value: unknown): value is Session {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    typeof (value as Record<string, unknown>).accessToken === 'string' &&
    typeof (value as Record<string, unknown>).refreshToken === 'string' &&
    typeof (value as Record<string, unknown>).user === 'object' &&
    (value as Record<string, unknown>).user !== null
  );
}
