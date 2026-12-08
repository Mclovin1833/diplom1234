import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/browser';

export class PasskeyApiError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PasskeyApiError';
  }
}

async function postJson(path: string, body: unknown): Promise<unknown> {
  const response = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });

  const data: unknown = await response.json();

  if (!response.ok) {
    if (
      typeof data === 'object' &&
      data !== null &&
      'error' in data &&
      typeof data.error === 'object' &&
      data.error !== null &&
      'message' in data.error &&
      typeof data.error.message === 'string'
    ) {
      throw new PasskeyApiError(data.error.message);
    }

    throw new PasskeyApiError('The request could not be completed.');
  }

  return data;
}

export async function requestEnrollmentLink(email: string): Promise<string> {
  const data = await postJson('/api/auth/passkey/enrollment-links', { email });

  if (
    typeof data !== 'object' ||
    data === null ||
    !('message' in data) ||
    typeof data.message !== 'string'
  ) {
    throw new PasskeyApiError('The request could not be completed.');
  }

  return data.message;
}

export async function requestRegistrationOptions(enrollmentToken: string): Promise<{
  ceremonyId: string;
  optionsJSON: PublicKeyCredentialCreationOptionsJSON;
}> {
  const data = await postJson('/api/auth/passkey/registration/options', {
    enrollmentToken,
  });

  if (
    typeof data !== 'object' ||
    data === null ||
    !('ceremonyId' in data) ||
    typeof data.ceremonyId !== 'string' ||
    !('options' in data) ||
    typeof data.options !== 'object' ||
    data.options === null
  ) {
    throw new PasskeyApiError('The registration ceremony could not be started.');
  }

  return {
    ceremonyId: data.ceremonyId,
    optionsJSON: data.options as PublicKeyCredentialCreationOptionsJSON,
  };
}

export async function verifyRegistration(
  ceremonyId: string,
  response: RegistrationResponseJSON,
): Promise<void> {
  const data = await postJson('/api/auth/passkey/registration/verify', {
    ceremonyId,
    response,
  });

  if (
    typeof data !== 'object' ||
    data === null ||
    !('status' in data) ||
    data.status !== 'registered'
  ) {
    throw new PasskeyApiError('The registration could not be confirmed.');
  }
}

export async function requestAuthenticationOptions(): Promise<{
  ceremonyId: string;
  optionsJSON: PublicKeyCredentialRequestOptionsJSON;
}> {
  const data = await postJson('/api/auth/passkey/login/options', {});

  if (
    typeof data !== 'object' ||
    data === null ||
    !('ceremonyId' in data) ||
    typeof data.ceremonyId !== 'string' ||
    data.ceremonyId.length === 0 ||
    !('options' in data) ||
    typeof data.options !== 'object' ||
    data.options === null ||
    !('challenge' in data.options) ||
    typeof data.options.challenge !== 'string' ||
    data.options.challenge.length === 0
  ) {
    throw new PasskeyApiError('Passkey login could not be started.');
  }

  return {
    ceremonyId: data.ceremonyId,
    optionsJSON: data.options as PublicKeyCredentialRequestOptionsJSON,
  };
}

export async function verifyAuthentication(
  ceremonyId: string,
  response: AuthenticationResponseJSON,
): Promise<void> {
  const data = await postJson('/api/auth/passkey/login/verify', {
    ceremonyId,
    response,
  });

  if (
    typeof data !== 'object' ||
    data === null ||
    !('status' in data) ||
    data.status !== 'authenticated' ||
    !('authMethod' in data) ||
    data.authMethod !== 'PASSKEY'
  ) {
    throw new PasskeyApiError('Passkey authentication could not be confirmed.');
  }
}