import { ApiError, isRecord, mutateWithCsrf, requestJson } from './client';

export type PasswordRegistrationResult = {
  status: 'accepted';
  message: string;
};

export type PasswordLoginResult =
  | {
      status: 'authenticated';
      userId: string;
      email: string;
      displayName: string | null;
    }
  | {
      status: 'totp-required';
      csrfToken: string;
      expiresAt: string;
    };

const CSRF_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export async function registerWithPassword(
  email: string,
  password: string,
): Promise<PasswordRegistrationResult> {
  const data = await requestJson('/api/auth/password/register', {
    method: 'POST',
    body: { email, password },
  });

  if (
    !isRecord(data) ||
    data.status !== 'accepted' ||
    typeof data.message !== 'string'
  ) {
    throw new ApiError('The registration request could not be confirmed.', 500);
  }

  return {
    status: 'accepted',
    message: data.message,
  };
}

export async function loginWithPassword(
  email: string,
  password: string,
): Promise<PasswordLoginResult> {
  const data = await requestJson('/api/auth/password/login', {
    method: 'POST',
    body: { email, password },
  });

  if (
    isRecord(data) &&
    data.status === 'totp-required' &&
    typeof data.csrfToken === 'string' &&
    CSRF_TOKEN_PATTERN.test(data.csrfToken) &&
    typeof data.expiresAt === 'string' &&
    !Number.isNaN(Date.parse(data.expiresAt))
  ) {
    return {
      status: 'totp-required',
      csrfToken: data.csrfToken,
      expiresAt: data.expiresAt,
    };
  }

  if (
    !isRecord(data) ||
    data.status !== 'authenticated' ||
    data.authMethod !== 'PASSWORD' ||
    !isRecord(data.user) ||
    typeof data.user.id !== 'string' ||
    typeof data.user.email !== 'string' ||
    !(
      data.user.displayName === null ||
      typeof data.user.displayName === 'string'
    )
  ) {
    throw new ApiError('The sign-in session could not be confirmed.', 500);
  }

  return {
    status: 'authenticated',
    userId: data.user.id,
    email: data.user.email,
    displayName: data.user.displayName,
  };
}

export async function changePassword(
  currentPassword: string,
  newPassword: string,
): Promise<number> {
  const data = await mutateWithCsrf(
    'POST',
    '/api/auth/password/change',
    { currentPassword, newPassword },
  );

  if (
    !isRecord(data) ||
    data.status !== 'password-changed' ||
    typeof data.revokedSessions !== 'number' ||
    !Number.isSafeInteger(data.revokedSessions) ||
    data.revokedSessions < 0
  ) {
    throw new ApiError('The password could not be changed.', 500);
  }

  return data.revokedSessions;
}
