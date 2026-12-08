export type HttpMethod = 'GET' | 'POST' | 'PATCH' | 'DELETE';

export class ApiError extends Error {
  status: number;
  code: string | null;

  constructor(message: string, status: number, code: string | null = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

type RequestOptions = {
  method?: HttpMethod;
  headers?: Record<string, string>;
  body?: unknown;
};

const CSRF_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readError(data: unknown) {
  if (
    isRecord(data) &&
    isRecord(data.error) &&
    typeof data.error.message === 'string'
  ) {
    return {
      code: typeof data.error.code === 'string' ? data.error.code : null,
      message: data.error.message,
    };
  }

  return {
    code: null,
    message: 'The request could not be completed.',
  };
}

export async function requestJson(
  path: string,
  { method = 'GET', headers = {}, body }: RequestOptions = {},
): Promise<unknown> {
  let response: Response;

  try {
    response = await fetch(path, {
      method,
      credentials: 'same-origin',
      cache: 'no-store',
      headers: {
        Accept: 'application/json',
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...headers,
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  } catch {
    throw new ApiError('The request could not be completed.', 0);
  }

  if (response.status === 204) {
    return null;
  }

  const contentType = response.headers.get('content-type') ?? '';
  const data: unknown = contentType.includes('application/json')
    ? await response.json()
    : null;

  if (!response.ok) {
    const error = readError(data);
    throw new ApiError(error.message, response.status, error.code);
  }

  return data;
}

export async function mutateWithCsrf(
  method: Exclude<HttpMethod, 'GET'>,
  path: string,
  body?: unknown,
): Promise<unknown> {
  const csrfData = await requestJson('/api/auth/csrf');

  if (
    !isRecord(csrfData) ||
    typeof csrfData.csrfToken !== 'string' ||
    !CSRF_TOKEN_PATTERN.test(csrfData.csrfToken)
  ) {
    throw new ApiError('The security token could not be loaded.', 500);
  }

  return requestJson(path, {
    method,
    headers: {
      'X-CSRF-Token': csrfData.csrfToken,
    },
    body,
  });
}
