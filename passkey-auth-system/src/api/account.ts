import { ApiError, isRecord, requestJson } from './client';

export type AccountAuthMethod = 'PASSKEY' | 'PASSWORD' | 'PASSWORD_TOTP';

export type CurrentAccount = {
  user: {
    id: string;
    email: string;
    displayName: string | null;
    status: 'ACTIVE';
  };
  authMethod: AccountAuthMethod;
  activePasskeyCount: number;
  lastSignInAt: string | null;
  hasPassword: boolean;
};

function isAuthMethod(value: unknown): value is AccountAuthMethod {
  return (
    value === 'PASSKEY' ||
    value === 'PASSWORD' ||
    value === 'PASSWORD_TOTP'
  );
}

function isIsoDate(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value));
}

export async function getCurrentAccount(): Promise<CurrentAccount> {
  const data = await requestJson('/api/auth/me');

  if (
    !isRecord(data) ||
    data.authenticated !== true ||
    !isRecord(data.user) ||
    typeof data.user.id !== 'string' ||
    typeof data.user.email !== 'string' ||
    !(
      data.user.displayName === null ||
      typeof data.user.displayName === 'string'
    ) ||
    data.user.status !== 'ACTIVE' ||
    !isAuthMethod(data.authMethod) ||
    typeof data.activePasskeyCount !== 'number' ||
    !Number.isSafeInteger(data.activePasskeyCount) ||
    data.activePasskeyCount < 0 ||
    !(data.lastSignInAt === null || isIsoDate(data.lastSignInAt)) ||
    typeof data.hasPassword !== 'boolean'
  ) {
    throw new ApiError('The account details could not be read.', 500);
  }

  return {
    user: {
      id: data.user.id,
      email: data.user.email,
      displayName: data.user.displayName,
      status: data.user.status,
    },
    authMethod: data.authMethod,
    activePasskeyCount: data.activePasskeyCount,
    lastSignInAt: data.lastSignInAt,
    hasPassword: data.hasPassword,
  };
}
