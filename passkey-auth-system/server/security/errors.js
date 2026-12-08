export class HttpError extends Error {
  constructor(statusCode, code, message) {
    super(message);
    this.name = 'HttpError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export class UnauthorizedError extends HttpError {
  constructor() {
    super(401, 'UNAUTHORIZED', 'Authentication required');
  }
}

export class ValidationError extends HttpError {
  constructor() {
    super(400, 'VALIDATION_ERROR', 'Invalid request');
  }
}

export class NotFoundError extends HttpError {
  constructor() {
    super(404, 'NOT_FOUND', 'Resource not found');
  }
}

export class ContentTypeError extends HttpError {
  constructor() {
    super(415, 'UNSUPPORTED_MEDIA_TYPE', 'Content-Type must be application/json');
  }
}

export class PayloadTooLargeError extends HttpError {
  constructor() {
    super(413, 'PAYLOAD_TOO_LARGE', 'Request body is too large');
  }
}

export class EmailAlreadyRegisteredError extends HttpError {
  constructor() {
    super(409, 'EMAIL_ALREADY_REGISTERED', 'Email is already registered');
  }
}

export class DatabaseUnavailableError extends HttpError {
  constructor(message = 'Registration is temporarily unavailable') {
    super(503, 'DATABASE_UNAVAILABLE', message);
  }
}

export class CsrfRejectedError extends HttpError {
  constructor() {
    super(403, 'CSRF_REJECTED', 'CSRF validation failed');
  }
}

export class LastCredentialError extends HttpError {
  constructor() {
    super(
      409,
      'LAST_CREDENTIAL',
      'At least one active passkey must remain on the account',
    );
  }
}

export class InvalidEnrollmentGrantError extends HttpError {
  constructor() {
    super(400, 'INVALID_ENROLLMENT_GRANT', 'Enrollment link is invalid or expired');
  }
}

export class InvalidRegistrationChallengeError extends HttpError {
  constructor() {
    super(400, 'INVALID_REGISTRATION_CHALLENGE', 'Registration ceremony is invalid or expired');
  }
}

export class InvalidRegistrationResponseError extends HttpError {
  constructor() {
    super(400, 'INVALID_REGISTRATION_RESPONSE', 'Passkey registration response is invalid');
  }
}

export class InvalidAuthenticationChallengeError extends HttpError {
  constructor() {
    super(
      400,
      'INVALID_AUTHENTICATION_CHALLENGE',
      'Authentication ceremony is invalid or expired',
    );
  }
}

export class InvalidCredentialsError extends HttpError {
  constructor() {
    super(401, 'INVALID_CREDENTIALS', 'Email or password is incorrect');
  }
}

export class WeakPasswordError extends HttpError {
  constructor() {
    super(
      400,
      'WEAK_PASSWORD',
      'Password must be between 12 and 128 characters',
    );
  }
}

export class RateLimitedError extends HttpError {
  constructor() {
    super(429, 'RATE_LIMITED', 'Too many requests. Try again later');
  }
}

export class AuthRateLimitedError extends HttpError {
  constructor() {
    super(
      429,
      'AUTH_RATE_LIMITED',
      'Too many sign-in attempts. Try again later',
    );
  }
}

export class InvalidCurrentPasswordError extends HttpError {
  constructor() {
    super(400, 'INVALID_CURRENT_PASSWORD', 'Current password is incorrect');
  }
}

export class PasswordNotSetError extends HttpError {
  constructor() {
    super(409, 'PASSWORD_NOT_SET', 'This account does not have a password');
  }
}

export class PasswordChangeConflictError extends HttpError {
  constructor() {
    super(
      409,
      'PASSWORD_CHANGE_CONFLICT',
      'Password could not be changed. Try again',
    );
  }
}

export class TotpAlreadyEnabledError extends HttpError {
  constructor() {
    super(
      409,
      'TOTP_ALREADY_ENABLED',
      'Two-factor authentication is already enabled',
    );
  }
}

export class TotpNotEnabledError extends HttpError {
  constructor() {
    super(
      409,
      'TOTP_NOT_ENABLED',
      'Two-factor authentication is not enabled',
    );
  }
}

export class TotpNotPendingError extends HttpError {
  constructor() {
    super(
      409,
      'TOTP_NOT_PENDING',
      'No two-factor enrollment is awaiting confirmation',
    );
  }
}

export class TotpEnrollmentExpiredError extends HttpError {
  constructor() {
    super(
      400,
      'TOTP_ENROLLMENT_EXPIRED',
      'Two-factor enrollment has expired',
    );
  }
}

export class InvalidTotpCodeError extends HttpError {
  constructor() {
    super(
      400,
      'INVALID_TOTP_CODE',
      'Verification code is incorrect',
    );
  }
}

export class InvalidTotpChallengeError extends HttpError {
  constructor() {
    super(
      401,
      'INVALID_TOTP_CHALLENGE',
      'Two-factor verification is invalid or expired',
    );
  }
}

export class TotpRateLimitedError extends HttpError {
  constructor() {
    super(
      429,
      'TOTP_RATE_LIMITED',
      'Too many verification attempts. Try again later',
    );
  }
}

export class TotpServiceUnavailableError extends HttpError {
  constructor() {
    super(
      503,
      'TOTP_UNAVAILABLE',
      'Two-factor authentication is temporarily unavailable',
    );
  }
}

export class AuthenticationFailedError extends HttpError {
  constructor() {
    super(
      401,
      'AUTHENTICATION_FAILED',
      'Passkey authentication failed',
    );
  }
}

export class CredentialAlreadyRegisteredError extends HttpError {
  constructor() {
    super(409, 'CREDENTIAL_ALREADY_REGISTERED', 'This passkey is already registered');
  }
}

export function notFoundHandler(_request, _response, next) {
  next(new NotFoundError());
}

function safeLog(logger, entry) {
  try {
    logger.error(JSON.stringify(entry));
  } catch {
    return;
  }
}

export function createErrorHandler({ logger = console } = {}) {
  return (error, request, response, next) => {
    if (response.headersSent) {
      next(error);
      return;
    }

    let statusCode = 500;
    let code = 'INTERNAL_ERROR';
    let message = 'Internal server error';

    if (error instanceof HttpError) {
      statusCode = error.statusCode;
      code = error.code;
      message = error.message;
    } else if (error?.type === 'entity.parse.failed') {
      statusCode = 400;
      code = 'INVALID_JSON';
      message = 'Invalid JSON body';
    } else if (error?.type === 'entity.too.large') {
      statusCode = 413;
      code = 'PAYLOAD_TOO_LARGE';
      message = 'Request body is too large';
    }

    const requestId = typeof request.requestId === 'string' ? request.requestId : 'unknown';

    safeLog(logger, {
      event: 'request_error',
      requestId,
      code,
      status: statusCode,
    });

    response.status(statusCode).json({
      error: {
        code,
        message,
        requestId,
      },
    });
  };
}
