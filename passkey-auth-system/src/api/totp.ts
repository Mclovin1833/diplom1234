import { ApiError, isRecord, mutateWithCsrf, requestJson } from './client';

const CSRF_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}T/;
const RECOVERY_CODE_PATTERN = /^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$/;

export type TotpStatus = {
  enabled: boolean;
  pending: boolean;
  confirmedAt: string | null;
  pendingExpiresAt: string | null;
  recoveryCodesRemaining: number;
};

export type TotpEnrollment = {
  secret: string;
  otpauthUri: string;
  qrCodeDataUrl: string;
  expiresAt: string;
};

export type TotpEnabledResult = {
  enabledAt: string;
  recoveryCodes: string[];
};

export type PasswordTotpLoginResult = {
  userId: string;
  email: string;
  displayName: string | null;
};

function requireIsoDate(value: unknown, message: string): string {
  if (typeof value !== 'string' || !ISO_DATE_PATTERN.test(value)) {
    throw new ApiError(message, 500);
  }

  return value;
}

function parseRecoveryCodes(value: unknown, message: string): string[] {
  if (
    !Array.isArray(value) ||
    value.length < 10 ||
    !value.every(
      (code) =>
        typeof code === 'string' && RECOVERY_CODE_PATTERN.test(code),
    )
  ) {
    throw new ApiError(message, 500);
  }

  return value;
}

export async function getTotpStatus(): Promise<TotpStatus> {
  const data = await requestJson('/api/auth/totp/status');

  if (
    !isRecord(data) ||
    typeof data.enabled !== 'boolean' ||
    typeof data.pending !== 'boolean' ||
    !(
      data.confirmedAt === null ||
      typeof data.confirmedAt === 'string'
    ) ||
    !(
      data.pendingExpiresAt === null ||
      typeof data.pendingExpiresAt === 'string'
    ) ||
    typeof data.recoveryCodesRemaining !== 'number' ||
    !Number.isSafeInteger(data.recoveryCodesRemaining) ||
    data.recoveryCodesRemaining < 0
  ) {
    throw new ApiError(
      'Two-factor authentication status could not be read.',
      500,
    );
  }

  return {
    enabled: data.enabled,
    pending: data.pending,
    confirmedAt:
      data.confirmedAt === null
        ? null
        : requireIsoDate(
            data.confirmedAt,
            'Two-factor authentication status could not be read.',
          ),
    pendingExpiresAt:
      data.pendingExpiresAt === null
        ? null
        : requireIsoDate(
            data.pendingExpiresAt,
            'Two-factor authentication status could not be read.',
          ),
    recoveryCodesRemaining: data.recoveryCodesRemaining,
  };
}

export async function startTotpEnrollment(
  currentPassword: string,
): Promise<TotpEnrollment> {
  const data = await mutateWithCsrf(
    'POST',
    '/api/auth/totp/enroll',
    { currentPassword },
  );

  if (
    !isRecord(data) ||
    data.status !== 'pending' ||
    typeof data.secret !== 'string' ||
    data.secret.length === 0 ||
    typeof data.otpauthUri !== 'string' ||
    !data.otpauthUri.startsWith('otpauth://totp/') ||
    typeof data.qrCodeDataUrl !== 'string' ||
    !data.qrCodeDataUrl.startsWith('data:image/')
  ) {
    throw new ApiError(
      'Two-factor enrollment could not be started.',
      500,
    );
  }

  return {
    secret: data.secret,
    otpauthUri: data.otpauthUri,
    qrCodeDataUrl: data.qrCodeDataUrl,
    expiresAt: requireIsoDate(
      data.expiresAt,
      'Two-factor enrollment could not be started.',
    ),
  };
}

export async function confirmTotpEnrollment(
  code: string,
): Promise<TotpEnabledResult> {
  const data = await mutateWithCsrf(
    'POST',
    '/api/auth/totp/confirm',
    { code },
  );

  if (
    !isRecord(data) ||
    data.status !== 'enabled' ||
    data.status === 'enabled' &&
      !('recoveryCodes' in data)
  ) {
    throw new ApiError(
      'Two-factor authentication could not be enabled.',
      500,
    );
  }

  return {
    enabledAt: requireIsoDate(
      data.enabledAt,
      'Two-factor authentication could not be enabled.',
    ),
    recoveryCodes: parseRecoveryCodes(
      data.recoveryCodes,
      'Two-factor authentication could not be enabled.',
    ),
  };
}

export async function disableTotp(
  currentPassword: string,
  code: string,
): Promise<void> {
  const data = await mutateWithCsrf('DELETE', '/api/auth/totp', {
    currentPassword,
    code,
    confirm: true,
  });

  if (!isRecord(data) || data.status !== 'disabled') {
    throw new ApiError(
      'Two-factor authentication could not be disabled.',
      500,
    );
  }
}

export async function regenerateRecoveryCodes(
  currentPassword: string,
  code: string,
): Promise<string[]> {
  const data = await mutateWithCsrf(
    'POST',
    '/api/auth/totp/recovery-codes/regenerate',
    { currentPassword, code },
  );

  if (
    !isRecord(data) ||
    data.status !== 'regenerated' ||
    typeof data.recoveryCodesRemaining !== 'number'
  ) {
    throw new ApiError(
      'Recovery codes could not be regenerated.',
      500,
    );
  }

  return parseRecoveryCodes(
    data.recoveryCodes,
    'Recovery codes could not be regenerated.',
  );
}

export async function verifyPasswordTotp(
  csrfToken: string,
  code: string,
): Promise<PasswordTotpLoginResult> {
  if (!CSRF_TOKEN_PATTERN.test(csrfToken)) {
    throw new ApiError('The security token is invalid.', 403);
  }

  const data = await requestJson('/api/auth/password/totp/verify', {
    method: 'POST',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
    body: { code },
  });

  if (
    !isRecord(data) ||
    data.status !== 'authenticated' ||
    data.authMethod !== 'PASSWORD_TOTP' ||
    !isRecord(data.user) ||
    typeof data.user.id !== 'string' ||
    typeof data.user.email !== 'string' ||
    !(
      data.user.displayName === null ||
      typeof data.user.displayName === 'string'
    )
  ) {
    throw new ApiError(
      'The sign-in session could not be confirmed.',
      500,
    );
  }

  return {
    userId: data.user.id,
    email: data.user.email,
    displayName: data.user.displayName,
  };
}
