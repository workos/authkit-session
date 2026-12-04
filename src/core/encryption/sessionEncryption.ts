import { CompactSign, compactVerify } from 'jose';
import type { SessionEncryption } from '../session/types.js';

const IRON_SEAL_PREFIX = 'Fe26.';
const signedSessionAlgorithm = 'HS256';
const signedSessionType = 'authkit-session+jws';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

async function deriveSigningKey(password: string): Promise<CryptoKey> {
  if (password.length < 32) {
    throw new Error('Cookie password must be at least 32 characters');
  }

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    'HKDF',
    false,
    ['deriveKey'],
  );

  // Domain-separate the session signing key from the keys used by Iron.
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(),
      info: encoder.encode('workos-authkit/session-signing/v1'),
    },
    keyMaterial,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign', 'verify'],
  );
}

export interface SessionEncryptionAdapterOptions {
  /**
   * By default, session cookies are sealed with iron-webcrypto.
   * Pass `{ mode: 'unsealed' }` to write signed but unencrypted session cookies.
   * PKCE state (TTL > 0) is always sealed because it appears in the OAuth
   * `state` URL parameter.
   */
  mode?: 'sealed' | 'unsealed';
}

/**
 * Bidirectional session encryption adapter.
 *
 * Both modes read Iron seals and signed session cookies, never unsigned JSON.
 * Deploy the adapter to all readers before opting into signed writes.
 * Only Iron seals are permitted for PKCE state.
 */
export class SessionEncryptionAdapter implements SessionEncryption {
  private readonly ironEncryption: SessionEncryption;
  private readonly mode: 'sealed' | 'unsealed';

  constructor(
    ironEncryption: SessionEncryption,
    options: SessionEncryptionAdapterOptions = {},
  ) {
    this.ironEncryption = ironEncryption;
    this.mode = options.mode ?? 'sealed';
  }

  async sealData(
    data: unknown,
    options: { password: string; ttl?: number | undefined },
  ): Promise<string> {
    if (this.mode === 'sealed' || (options.ttl != null && options.ttl > 0)) {
      return this.ironEncryption.sealData(data, options);
    }
    const payload = JSON.stringify(data);
    if (payload === undefined) {
      throw new Error('Session payload is not JSON serializable');
    }
    return new CompactSign(encoder.encode(payload))
      .setProtectedHeader({
        alg: signedSessionAlgorithm,
        typ: signedSessionType,
      })
      .sign(await deriveSigningKey(options.password));
  }

  async unsealData<T = unknown>(
    encryptedData: string,
    options: { password: string; ttl?: number | undefined },
  ): Promise<T> {
    // PKCE state requires a seal, not just a signature.
    if (
      (options.ttl != null && options.ttl > 0) ||
      encryptedData.startsWith(IRON_SEAL_PREFIX)
    ) {
      return this.ironEncryption.unsealData<T>(encryptedData, options);
    }
    const { payload, protectedHeader } = await compactVerify(
      encryptedData,
      await deriveSigningKey(options.password),
      { algorithms: [signedSessionAlgorithm] },
    );
    if (protectedHeader.typ !== signedSessionType) {
      throw new Error('Invalid signed session cookie type');
    }
    return JSON.parse(decoder.decode(payload)) as T;
  }
}
