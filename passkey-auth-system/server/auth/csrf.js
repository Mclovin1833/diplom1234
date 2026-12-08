import { randomBytes, timingSafeEqual } from 'node:crypto';

import { parseCookieHeader } from '../security/cookies.js';
import { CsrfRejectedError } from '../security/errors.js';

const CSRF_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function isCanonicalCsrfToken(value) {
  if (typeof value !== 'string' || !CSRF_TOKEN_PATTERN.test(value)) {
    return false;
  }

  const decoded = Buffer.from(value, 'base64url');

  return (
    decoded.length === 32 &&
    decoded.toString('base64url') === value
  );
}

export function getCsrfCookieName(config) {
  return `${config.cookie.name}_csrf`;
}

export function generateCsrfToken() {
  return randomBytes(32).toString('base64url');
}

export function readCsrfToken(request, config) {
  const cookies = parseCookieHeader(request.headers.cookie);
  const token = cookies[getCsrfCookieName(config)];

  return isCanonicalCsrfToken(token) ? token : null;
}

export function createCsrfCookie(config, token, expiresAt) {
  if (!isCanonicalCsrfToken(token)) {
    throw new Error('INVALID_CSRF_TOKEN');
  }

  const remainingMs = expiresAt.getTime() - Date.now();

  if (remainingMs <= 0) {
    throw new Error('SESSION_EXPIRED');
  }

  const maxAgeSeconds = Math.floor(
    Math.min(remainingMs, config.cookie.maxAgeMs) / 1000,
  );

  const attributes = [
    `${getCsrfCookieName(config)}=${token}`,
    'Path=/',
    `SameSite=${config.cookie.sameSite}`,
    `Max-Age=${maxAgeSeconds}`,
  ];

  if (config.cookie.secure) {
    attributes.push('Secure');
  }

  return attributes.join('; ');
}

export function clearCsrfCookie(config) {
  const attributes = [
    `${getCsrfCookieName(config)}=`,
    'Path=/',
    `SameSite=${config.cookie.sameSite}`,
    'Max-Age=0',
  ];

  if (config.cookie.secure) {
    attributes.push('Secure');
  }

  return attributes.join('; ');
}

export function csrfTokenMatches(request, config) {
  const cookieToken = readCsrfToken(request, config);
  const headerToken = request.get('X-CSRF-Token');

  if (cookieToken === null || !isCanonicalCsrfToken(headerToken)) {
    return false;
  }

  const cookieBytes = Buffer.from(cookieToken, 'utf8');
  const headerBytes = Buffer.from(headerToken, 'utf8');

  return (
    cookieBytes.length === headerBytes.length &&
    timingSafeEqual(cookieBytes, headerBytes)
  );
}

export async function recordCsrfRejection(
  prisma,
  logger,
  {
    userId = null,
    sessionId = null,
    authMethod = null,
    requestId,
  } = {},
) {
  if (!prisma?.securityEvent?.create) {
    return;
  }

  try {
    await prisma.securityEvent.create({
      data: {
        userId,
        sessionId,
        eventType: 'CSRF_REJECTED',
        authMethod,
        outcome: 'DENIED',
        reasonCode: 'CSRF_TOKEN_INVALID',
      },
    });
  } catch {
    try {
      logger.error(
        JSON.stringify({
          event: 'csrf_audit_failed',
          requestId,
          reasonCode: 'CSRF_TOKEN_INVALID',
        }),
      );
    } catch {
      // Do not expose request data in logs.
    }
  }
}

export function requireCsrf(config, { prisma, logger = console } = {}) {
  return async (request, _response, next) => {
    if (csrfTokenMatches(request, config)) {
      next();
      return;
    }

    await recordCsrfRejection(prisma, logger, {
      userId: request.user?.id ?? null,
      sessionId: request.session?.id ?? null,
      authMethod: request.session?.authMethod ?? null,
      requestId: request.requestId,
    });

    next(new CsrfRejectedError());
  };
}
