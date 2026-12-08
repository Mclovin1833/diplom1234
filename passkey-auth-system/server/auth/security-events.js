import {
  DatabaseUnavailableError,
  ValidationError,
} from '../security/errors.js';

const SECURITY_EVENT_TYPES = new Set([
  'USER_REGISTERED',
  'USER_DISABLED',
  'USER_DELETED',
  'LOGIN_SUCCEEDED',
  'LOGIN_FAILED',
  'LOGOUT_SUCCEEDED',
  'SESSION_EXPIRED',
  'SESSION_REVOKED',
  'SESSION_ROTATED',
  'PASSWORD_CHANGED',
  'TOTP_ENROLLMENT_STARTED',
  'TOTP_ENABLED',
  'TOTP_DISABLED',
  'TOTP_VERIFICATION_SUCCEEDED',
  'TOTP_VERIFICATION_FAILED',
  'RECOVERY_CODE_USED',
  'RECOVERY_CODES_REGENERATED',
  'PASSKEY_REGISTRATION_STARTED',
  'PASSKEY_REGISTERED',
  'PASSKEY_REGISTRATION_FAILED',
  'PASSKEY_AUTHENTICATION_FAILED',
  'PASSKEY_REVOKED',
  'PASSKEY_COUNTER_ANOMALY',
  'AUTH_RATE_LIMITED',
  'CSRF_REJECTED',
]);

const EVENT_DESCRIPTIONS = {
  USER_REGISTERED: 'Account registered',
  USER_DISABLED: 'Account disabled',
  USER_DELETED: 'Account deleted',
  LOGIN_SUCCEEDED: 'Sign-in succeeded',
  LOGIN_FAILED: 'Sign-in failed',
  LOGOUT_SUCCEEDED: 'Sign-out completed',
  SESSION_EXPIRED: 'Session expired',
  SESSION_REVOKED: 'Session revoked',
  SESSION_ROTATED: 'Session rotated',
  PASSWORD_CHANGED: 'Password changed',
  TOTP_ENROLLMENT_STARTED: 'TOTP enrollment started',
  TOTP_ENABLED: 'TOTP enabled',
  TOTP_DISABLED: 'TOTP disabled',
  TOTP_VERIFICATION_SUCCEEDED: 'TOTP verification succeeded',
  TOTP_VERIFICATION_FAILED: 'TOTP verification failed',
  RECOVERY_CODE_USED: 'Recovery code used',
  RECOVERY_CODES_REGENERATED: 'Recovery codes regenerated',
  PASSKEY_REGISTRATION_STARTED: 'Passkey registration started',
  PASSKEY_REGISTERED: 'Passkey registered',
  PASSKEY_REGISTRATION_FAILED: 'Passkey registration failed',
  PASSKEY_AUTHENTICATION_FAILED: 'Passkey sign-in failed',
  PASSKEY_REVOKED: 'Passkey revoked',
  PASSKEY_COUNTER_ANOMALY: 'Passkey counter anomaly detected',
  AUTH_RATE_LIMITED: 'Authentication rate limited',
  CSRF_REJECTED: 'Cross-site request rejected',
};

const DEFAULT_PAGE_SIZE = 20;
const MAX_PAGE_SIZE = 100;
const MAX_PAGE = 1_000_000;

function parsePositiveInteger(value, { fallback, maximum }) {
  if (value === undefined) {
    return fallback;
  }

  if (typeof value !== 'string' || !/^[1-9]\d*$/.test(value)) {
    throw new ValidationError();
  }

  const parsed = Number(value);

  if (!Number.isSafeInteger(parsed) || parsed > maximum) {
    throw new ValidationError();
  }

  return parsed;
}

function parseEventType(value) {
  if (value === undefined) {
    return null;
  }

  if (typeof value !== 'string' || !SECURITY_EVENT_TYPES.has(value)) {
    throw new ValidationError();
  }

  return value;
}

function parseDateBoundary(value) {
  if (value === undefined) {
    return null;
  }

  if (typeof value !== 'string' || value.length === 0) {
    throw new ValidationError();
  }

  const parsed = new Date(value);

  if (Number.isNaN(parsed.getTime())) {
    throw new ValidationError();
  }

  return parsed;
}

function serializeEvent(event) {
  return {
    id: event.id,
    eventType: event.eventType,
    description:
      EVENT_DESCRIPTIONS[event.eventType] ?? 'Security event recorded',
    outcome: event.outcome,
    authMethod: event.authMethod,
    reasonCode: event.reasonCode,
    sessionId: event.sessionId,
    createdAt: new Date(event.createdAt).toISOString(),
  };
}

function securityEventsUnavailable() {
  return new DatabaseUnavailableError(
    'Security events are temporarily unavailable',
  );
}

export function createSecurityEventHandlers(
  _config,
  { prisma } = {},
) {
  if (!prisma) {
    throw new Error('Security events require Prisma.');
  }

  async function list(request, response, next) {
    let page;
    let pageSize;
    let eventType;
    let from;
    let to;

    try {
      page = parsePositiveInteger(request.query.page, {
        fallback: 1,
        maximum: MAX_PAGE,
      });
      pageSize = parsePositiveInteger(request.query.pageSize, {
        fallback: DEFAULT_PAGE_SIZE,
        maximum: MAX_PAGE_SIZE,
      });
      eventType = parseEventType(request.query.eventType);
      from = parseDateBoundary(request.query.from);
      to = parseDateBoundary(request.query.to);

      if (from !== null && to !== null && from.getTime() > to.getTime()) {
        throw new ValidationError();
      }
    } catch (error) {
      next(error);
      return;
    }

    const where = {
      userId: request.user.id,
      ...(eventType === null ? {} : { eventType }),
      ...(from === null && to === null
        ? {}
        : {
            createdAt: {
              ...(from === null ? {} : { gte: from }),
              ...(to === null ? {} : { lte: to }),
            },
          }),
    };

    let total;
    let events;

    try {
      [total, events] = await Promise.all([
        prisma.securityEvent.count({ where }),
        prisma.securityEvent.findMany({
          where,
          select: {
            id: true,
            eventType: true,
            outcome: true,
            authMethod: true,
            reasonCode: true,
            sessionId: true,
            createdAt: true,
          },
          orderBy: [
            { createdAt: 'desc' },
            { id: 'desc' },
          ],
          skip: (page - 1) * pageSize,
          take: pageSize,
        }),
      ]);
    } catch {
      next(securityEventsUnavailable());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      events: events.map(serializeEvent),
      page,
      pageSize,
      total,
      totalPages: total === 0 ? 0 : Math.ceil(total / pageSize),
    });
  }

  return {
    list,
  };
}
