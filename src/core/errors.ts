export class AuthKitError extends Error {
  data?: Record<string, any>;

  constructor(message: string, cause?: unknown, data?: Record<string, any>) {
    super(message);
    this.name = 'AuthKitError';
    this.cause = cause;
    this.data = data;
  }
}

export class SessionEncryptionError extends AuthKitError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
    this.name = 'SessionEncryptionError';
  }
}

export class TokenValidationError extends AuthKitError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
    this.name = 'TokenValidationError';
  }
}

export class OAuthStateMismatchError extends AuthKitError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
    this.name = 'OAuthStateMismatchError';
  }
}

export class PKCECookieMissingError extends AuthKitError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
    this.name = 'PKCECookieMissingError';
  }
}

export class PKCEPayloadTooLargeError extends AuthKitError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
    this.name = 'PKCEPayloadTooLargeError';
  }
}

export class SessionCookieTooLargeError extends AuthKitError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
    this.name = 'SessionCookieTooLargeError';
  }
}

export class TokenRefreshError extends AuthKitError {
  readonly userId?: string;
  readonly sessionId?: string;

  constructor(
    message: string,
    cause?: unknown,
    context?: { userId?: string; sessionId?: string },
  ) {
    super(message, cause);
    this.name = 'TokenRefreshError';
    this.userId = context?.userId;
    this.sessionId = context?.sessionId;
  }
}
