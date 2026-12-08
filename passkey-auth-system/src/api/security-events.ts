import { ApiError, isRecord, requestJson } from './client';

import type { SessionAuthMethod } from './session';

export type SecurityEventType =
  | 'USER_REGISTERED'
  | 'USER_DISABLED'
  | 'USER_DELETED'
  | 'LOGIN_SUCCEEDED'
  | 'LOGIN_FAILED'
  | 'LOGOUT_SUCCEEDED'
  | 'SESSION_EXPIRED'
  | 'SESSION_REVOKED'
  | 'SESSION_ROTATED'
  | 'PASSWORD_CHANGED'
  | 'TOTP_ENROLLMENT_STARTED'
  | 'TOTP_ENABLED'
  | 'TOTP_DISABLED'
  | 'TOTP_VERIFICATION_SUCCEEDED'
  | 'TOTP_VERIFICATION_FAILED'
  | 'RECOVERY_CODE_USED'
  | 'RECOVERY_CODES_REGENERATED'
  | 'PASSKEY_REGISTRATION_STARTED'
  | 'PASSKEY_REGISTERED'
  | 'PASSKEY_REGISTRATION_FAILED'
  | 'PASSKEY_AUTHENTICATION_FAILED'
  | 'PASSKEY_REVOKED'
  | 'PASSKEY_COUNTER_ANOMALY'
  | 'AUTH_RATE_LIMITED'
  | 'CSRF_REJECTED';

export type SecurityEventOutcome = 'SUCCESS' | 'FAILURE' | 'DENIED';

export type SecurityEventSummary = {
  id: string;
  eventType: SecurityEventType;
  description: string;
  outcome: SecurityEventOutcome;
  authMethod: SessionAuthMethod | null;
  reasonCode: string | null;
  sessionId: string | null;
  createdAt: string;
};

export type SecurityEventPage = {
  events: SecurityEventSummary[];
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
};

export type SecurityEventQuery = {
  page?: number;
  pageSize?: number;
  eventType?: SecurityEventType;
  from?: string;
  to?: string;
};

export const SECURITY_EVENT_LABELS: Record<SecurityEventType, string> = {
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

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isEventType(value: unknown): value is SecurityEventType {
  return typeof value === 'string' && Object.hasOwn(SECURITY_EVENT_LABELS, value);
}

function isOutcome(value: unknown): value is SecurityEventOutcome {
  return value === 'SUCCESS' || value === 'FAILURE' || value === 'DENIED';
}

function isAuthMethod(value: unknown): value is SessionAuthMethod | null {
  return (
    value === null ||
    value === 'PASSKEY' ||
    value === 'PASSWORD' ||
    value === 'PASSWORD_TOTP'
  );
}

function isIsoDate(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value));
}

function parseEvent(value: unknown): SecurityEventSummary {
  if (
    !isRecord(value) ||
    typeof value.id !== 'string' ||
    !UUID_PATTERN.test(value.id) ||
    !isEventType(value.eventType) ||
    typeof value.description !== 'string' ||
    !isOutcome(value.outcome) ||
    !isAuthMethod(value.authMethod) ||
    !(value.reasonCode === null || typeof value.reasonCode === 'string') ||
    !(value.sessionId === null || typeof value.sessionId === 'string') ||
    !isIsoDate(value.createdAt)
  ) {
    throw new ApiError('The security event list could not be read.', 500);
  }

  return {
    id: value.id,
    eventType: value.eventType,
    description: value.description,
    outcome: value.outcome,
    authMethod: value.authMethod,
    reasonCode: value.reasonCode,
    sessionId: value.sessionId,
    createdAt: value.createdAt,
  };
}

function requireInteger(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new ApiError('The security event list could not be read.', 500);
  }

  return value;
}

export async function listSecurityEvents(
  query: SecurityEventQuery = {},
): Promise<SecurityEventPage> {
  const params = new URLSearchParams();

  if (query.page !== undefined) params.set('page', String(query.page));
  if (query.pageSize !== undefined) params.set('pageSize', String(query.pageSize));
  if (query.eventType !== undefined) params.set('eventType', query.eventType);
  if (query.from !== undefined) params.set('from', query.from);
  if (query.to !== undefined) params.set('to', query.to);

  const queryString = params.toString();
  const suffix = queryString === '' ? '' : `?${queryString}`;
  const data = await requestJson(`/api/security-events${suffix}`);

  if (
    !isRecord(data) ||
    !Array.isArray(data.events)
  ) {
    throw new ApiError('The security event list could not be read.', 500);
  }

  return {
    events: data.events.map(parseEvent),
    page: requireInteger(data.page),
    pageSize: requireInteger(data.pageSize),
    total: requireInteger(data.total),
    totalPages: requireInteger(data.totalPages),
  };
}
