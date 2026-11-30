import { createRemoteJWKSet, decodeJwt, jwtVerify } from 'jose';
import { once } from '../../utils.js';
import type { BaseTokenClaims, CustomClaims } from './types.js';
import type { WorkOS } from '@workos-inc/node';

// Restrict JWS algorithms explicitly so non-allowlisted variants (none, HS*, PS*, RS384/512) are rejected even if a JWK omits alg.
export const ALLOWED_JWT_ALGORITHMS = [
  'RS256',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
  'Ed25519',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
];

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
      await jwtVerify(token, this.getPublicKey(), {
        algorithms: ALLOWED_JWT_ALGORITHMS,
      });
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
