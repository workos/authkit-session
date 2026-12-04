import { createRemoteJWKSet, decodeJwt, jwtVerify } from 'jose';
import { once } from '../../utils.js';
import type { BaseTokenClaims, CustomClaims } from './types.js';
import type { WorkOS } from '@workos-inc/node';

export class TokenManager {
  private clientId: string;
  private client: WorkOS;

  constructor(clientId: string, client: WorkOS) {
    this.clientId = clientId;
    this.client = client;
  }

  private readonly getPublicKey = once(() =>
    createRemoteJWKSet(
      new URL(this.client.userManagement.getJwksUrl(this.clientId)),
    ),
  );

  async verifyToken(token: string): Promise<boolean> {
    try {
      // No `algorithms` allowlist: WorkOS decides which signing algorithms are
      // valid by publishing keys in the JWKS. jose only matches a token to a
      // JWKS key of the right type, so `none` and HS* tokens still fail.
      // ML-DSA signatures put a sealed session cookie over 4 KiB. Support for
      // larger cookies must land before WorkOS signs session tokens with ML-DSA.
      await jwtVerify(token, this.getPublicKey());
      return true;
    } catch {
      return false;
    }
  }

  parseTokenClaims<TCustomClaims = CustomClaims>(
    token: string,
  ): BaseTokenClaims & TCustomClaims {
    try {
      return decodeJwt<BaseTokenClaims & TCustomClaims>(token);
    } catch (cause) {
      throw new Error('Invalid token', { cause });
    }
  }

  isTokenExpiring(token: string, bufferSeconds?: number): boolean {
    const expiryTime = this.getTokenExpiryTime(token);
    if (!expiryTime) {
      return false;
    }

    const buffer = bufferSeconds ?? 60; // Default to 1 minute
    const currentTime = Math.floor(Date.now() / 1000); // Current time in seconds
    return expiryTime - currentTime <= buffer;
  }

  getTokenExpiryTime(token: string): number | null {
    const claims = this.parseTokenClaims(token);
    return claims.exp ?? null;
  }
}

export default TokenManager;
