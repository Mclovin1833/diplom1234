import {
  ApiError,
  isRecord,
  mutateWithCsrf,
  requestJson,
} from './client';

export type SessionAuthMethod = 'PASSKEY' | 'PASSWORD' | 'PASSWORD_TOTP';

export type SessionSummary = {
  id: string;
  authMethod: SessionAuthMethod;
  createdAt: string;
  lastSeenAt: string;
  idleExpiresAt: string;
  expiresAt: string;
  current: boolean;
};

export { ApiError as SessionApiError } from './client';

function isSessionAuthMethod(value: unknown): value is SessionAuthMethod {
  return (
    value === 'PASSKEY' ||
    value === 'PASSWORD' ||
    value === 'PASSWORD_TOTP'
  );
}

function isIsoDate(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    !Number.isNaN(Date.parse(value))
  );
}

function parseSession(value: unknown): SessionSummary {
  if (
    !isRecord(value) ||
    typeof value.id !== 'string' ||
    !isSessionAuthMethod(value.authMethod) ||
    !isIsoDate(value.createdAt) ||
    !isIsoDate(value.lastSeenAt) ||
    !isIsoDate(value.idleExpiresAt) ||
    !isIsoDate(value.expiresAt) ||
    typeof value.current !== 'boolean'
  ) {
    throw new ApiError('The session list could not be read.', 500);
  }

  return {
    id: value.id,
    authMethod: value.authMethod,
    createdAt: value.createdAt,
    lastSeenAt: value.lastSeenAt,
    idleExpiresAt: value.idleExpiresAt,
    expiresAt: value.expiresAt,
    current: value.current,
  };
}

export async function listSessions(): Promise<SessionSummary[]> {
  const data = await requestJson('/api/sessions');

  if (!isRecord(data) || !Array.isArray(data.sessions)) {
    throw new ApiError('The session list could not be read.', 500);
  }

  return data.sessions.map(parseSession);
}

export async function revokeSession(sessionId: string): Promise<void> {
  const data = await mutateWithCsrf(
    'POST',
    `/api/sessions/${encodeURIComponent(sessionId)}/revoke`,
  );

  if (
    !isRecord(data) ||
    data.status !== 'revoked' ||
    data.sessionId !== sessionId
  ) {
    throw new ApiError('The session could not be revoked.', 500);
  }
}

export async function revokeOtherSessions(): Promise<number> {
  const data = await mutateWithCsrf('POST', '/api/sessions/revoke-others');

  if (
    !isRecord(data) ||
    data.status !== 'revoked' ||
    typeof data.count !== 'number' ||
    !Number.isSafeInteger(data.count) ||
    data.count < 0
  ) {
    throw new ApiError('The other sessions could not be revoked.', 500);
  }

  return data.count;
}

export async function logout(): Promise<void> {
  await mutateWithCsrf('POST', '/api/auth/logout');
}
