import { ApiError, isRecord, mutateWithCsrf, requestJson } from './client';

export type CredentialDeviceType = 'SINGLE_DEVICE' | 'MULTI_DEVICE' | 'UNKNOWN';

export type CredentialAttachment = 'PLATFORM' | 'CROSS_PLATFORM' | null;

export type CredentialStatus = 'ACTIVE' | 'REVOKED';

export type CredentialSummary = {
  id: string;
  name: string;
  deviceType: CredentialDeviceType;
  attachment: CredentialAttachment;
  status: CredentialStatus;
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
};

const CREDENTIAL_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isIsoDate(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value));
}

function isNullableIsoDate(value: unknown): value is string | null {
  return value === null || isIsoDate(value);
}

function isDeviceType(value: unknown): value is CredentialDeviceType {
  return (
    value === 'SINGLE_DEVICE' ||
    value === 'MULTI_DEVICE' ||
    value === 'UNKNOWN'
  );
}

function isAttachment(value: unknown): value is CredentialAttachment {
  return value === null || value === 'PLATFORM' || value === 'CROSS_PLATFORM';
}

function isStatus(value: unknown): value is CredentialStatus {
  return value === 'ACTIVE' || value === 'REVOKED';
}

function parseCredential(value: unknown): CredentialSummary {
  if (
    !isRecord(value) ||
    typeof value.id !== 'string' ||
    !CREDENTIAL_ID_PATTERN.test(value.id) ||
    typeof value.name !== 'string' ||
    value.name.length === 0 ||
    !isDeviceType(value.deviceType) ||
    !isAttachment(value.attachment) ||
    !isStatus(value.status) ||
    !isIsoDate(value.createdAt) ||
    !isNullableIsoDate(value.lastUsedAt) ||
    !isNullableIsoDate(value.revokedAt)
  ) {
    throw new ApiError('The credential list could not be read.', 500);
  }

  return {
    id: value.id,
    name: value.name,
    deviceType: value.deviceType,
    attachment: value.attachment,
    status: value.status,
    createdAt: value.createdAt,
    lastUsedAt: value.lastUsedAt,
    revokedAt: value.revokedAt,
  };
}

export async function listCredentials(): Promise<CredentialSummary[]> {
  const data = await requestJson('/api/credentials');

  if (!isRecord(data) || !Array.isArray(data.credentials)) {
    throw new ApiError('The credential list could not be read.', 500);
  }

  return data.credentials.map(parseCredential);
}

export async function renameCredential(
  credentialId: string,
  name: string,
): Promise<CredentialSummary> {
  if (!CREDENTIAL_ID_PATTERN.test(credentialId)) {
    throw new ApiError('The credential could not be renamed.', 400);
  }

  const data = await mutateWithCsrf(
    'PATCH',
    `/api/credentials/${encodeURIComponent(credentialId)}`,
    { name },
  );

  if (!isRecord(data) || !('credential' in data)) {
    throw new ApiError('The credential could not be renamed.', 500);
  }

  return parseCredential(data.credential);
}

export async function revokeCredential(credentialId: string): Promise<void> {
  if (!CREDENTIAL_ID_PATTERN.test(credentialId)) {
    throw new ApiError('The credential could not be revoked.', 400);
  }

  const data = await mutateWithCsrf(
    'DELETE',
    `/api/credentials/${encodeURIComponent(credentialId)}`,
  );

  if (
    !isRecord(data) ||
    data.status !== 'revoked' ||
    data.credentialId !== credentialId
  ) {
    throw new ApiError('The credential could not be revoked.', 500);
  }
}
