import {
  ApiError,
  isRecord,
  mutateWithCsrf,
  requestJson,
} from './client';

export type ResearchMethod = 'PASSWORD' | 'PASSWORD_TOTP' | 'PASSKEY';
export type ResearchOutcome =
  | 'SUCCESS'
  | 'FAILURE'
  | 'CANCELLED'
  | 'EXPIRED'
  | 'ERROR';
export type ResearchErrorCategory =
  | 'INVALID_CREDENTIALS'
  | 'INVALID_TOTP'
  | 'INVALID_PASSKEY'
  | 'RATE_LIMITED'
  | 'USER_CANCELLED'
  | 'EXPIRED_CHALLENGE'
  | 'NETWORK_ERROR'
  | 'SERVER_ERROR'
  | 'OTHER';

export type ResearchExperiment = {
  id: string;
  name: string;
  authMethod: ResearchMethod;
  createdAt: string;
  attemptCount: number;
};

export type ResearchMethodMetrics = {
  authMethod: ResearchMethod;
  totalAttempts: number;
  successCount: number;
  failureCount: number;
  cancelledCount: number;
  expiredCount: number;
  errorCount: number;
  successRate: number | null;
  failureRate: number | null;
  averageDurationMs: number | null;
  medianDurationMs: number | null;
  minDurationMs: number | null;
  maxDurationMs: number | null;
  errorCategories: Record<string, number>;
  hasData: boolean;
};

export type ResearchTimelinePoint = {
  date: string;
  counts: Record<ResearchMethod, number>;
};

export type ResearchSummary = {
  filters: {
    method: ResearchMethod | null;
    experimentId: string | null;
    from: string | null;
    to: string | null;
  };
  attemptCount: number;
  methods: ResearchMethodMetrics[];
  timeline: ResearchTimelinePoint[];
};

export type ResearchAttempt = {
  id: string;
  experimentId: string;
  experimentName: string | null;
  authMethod: ResearchMethod;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  outcome: ResearchOutcome;
  errorCategory: ResearchErrorCategory | null;
};

export type ResearchAttemptPage = {
  attempts: ResearchAttempt[];
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
};

export type ResearchFilters = {
  method?: ResearchMethod | null;
  experimentId?: string | null;
  from?: string | null;
  to?: string | null;
};

export type NewResearchAttempt = {
  clientAttemptId: string;
  authMethod: ResearchMethod;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  outcome: ResearchOutcome;
  errorCategory: ResearchErrorCategory | null;
};

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const RESEARCH_METHODS: ResearchMethod[] = [
  'PASSWORD',
  'PASSWORD_TOTP',
  'PASSKEY',
];

export const RESEARCH_METHOD_LABELS: Record<ResearchMethod, string> = {
  PASSWORD: 'Password',
  PASSWORD_TOTP: 'Password + TOTP',
  PASSKEY: 'Passkey',
};

export const RESEARCH_OUTCOME_LABELS: Record<ResearchOutcome, string> = {
  SUCCESS: 'Success',
  FAILURE: 'Failure',
  CANCELLED: 'Cancelled',
  EXPIRED: 'Expired',
  ERROR: 'Error',
};

export const RESEARCH_ERROR_LABELS: Record<ResearchErrorCategory, string> = {
  INVALID_CREDENTIALS: 'Invalid credentials',
  INVALID_TOTP: 'Invalid TOTP code',
  INVALID_PASSKEY: 'Invalid passkey response',
  RATE_LIMITED: 'Rate limited',
  USER_CANCELLED: 'User cancelled',
  EXPIRED_CHALLENGE: 'Expired challenge',
  NETWORK_ERROR: 'Network error',
  SERVER_ERROR: 'Server error',
  OTHER: 'Other',
};

export function isResearchMethod(value: unknown): value is ResearchMethod {
  return (
    value === 'PASSWORD' ||
    value === 'PASSWORD_TOTP' ||
    value === 'PASSKEY'
  );
}

export function isResearchOutcome(value: unknown): value is ResearchOutcome {
  return (
    value === 'SUCCESS' ||
    value === 'FAILURE' ||
    value === 'CANCELLED' ||
    value === 'EXPIRED' ||
    value === 'ERROR'
  );
}

export function isResearchErrorCategory(
  value: unknown,
): value is ResearchErrorCategory {
  return (
    value === 'INVALID_CREDENTIALS' ||
    value === 'INVALID_TOTP' ||
    value === 'INVALID_PASSKEY' ||
    value === 'RATE_LIMITED' ||
    value === 'USER_CANCELLED' ||
    value === 'EXPIRED_CHALLENGE' ||
    value === 'NETWORK_ERROR' ||
    value === 'SERVER_ERROR' ||
    value === 'OTHER'
  );
}

function isUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID_PATTERN.test(value);
}

function isIsoTimestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value));
}

function isCount(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value >= 0
  );
}

function isRate(value: unknown): value is number | null {
  return value === null || (typeof value === 'number' && value >= 0 && value <= 1);
}

function isDuration(value: unknown): value is number | null {
  return value === null || isCount(value);
}

function parseErrorCategories(
  value: unknown,
  message: string,
): Record<string, number> {
  if (!isRecord(value)) {
    throw new ApiError(message, 500);
  }

  const categories: Record<string, number> = {};

  for (const [key, count] of Object.entries(value)) {
    if (!isResearchErrorCategory(key) || !isCount(count)) {
      throw new ApiError(message, 500);
    }

    categories[key] = count;
  }

  return categories;
}

function parseExperiment(value: unknown): ResearchExperiment {
  if (
    !isRecord(value) ||
    !isUuid(value.id) ||
    typeof value.name !== 'string' ||
    !isResearchMethod(value.authMethod) ||
    !isIsoTimestamp(value.createdAt) ||
    !isCount(value.attemptCount)
  ) {
    throw new ApiError('The experiment data could not be read.', 500);
  }

  return {
    id: value.id,
    name: value.name,
    authMethod: value.authMethod,
    createdAt: value.createdAt,
    attemptCount: value.attemptCount,
  };
}

function parseMethodMetrics(value: unknown): ResearchMethodMetrics {
  const message = 'Research metrics could not be read.';

  if (
    !isRecord(value) ||
    !isResearchMethod(value.authMethod) ||
    !isCount(value.totalAttempts) ||
    !isCount(value.successCount) ||
    !isCount(value.failureCount) ||
    !isCount(value.cancelledCount) ||
    !isCount(value.expiredCount) ||
    !isCount(value.errorCount) ||
    !isRate(value.successRate) ||
    !isRate(value.failureRate) ||
    !isDuration(value.averageDurationMs) ||
    !isDuration(value.medianDurationMs) ||
    !isDuration(value.minDurationMs) ||
    !isDuration(value.maxDurationMs) ||
    typeof value.hasData !== 'boolean'
  ) {
    throw new ApiError(message, 500);
  }

  return {
    authMethod: value.authMethod,
    totalAttempts: value.totalAttempts,
    successCount: value.successCount,
    failureCount: value.failureCount,
    cancelledCount: value.cancelledCount,
    expiredCount: value.expiredCount,
    errorCount: value.errorCount,
    successRate: value.successRate,
    failureRate: value.failureRate,
    averageDurationMs: value.averageDurationMs,
    medianDurationMs: value.medianDurationMs,
    minDurationMs: value.minDurationMs,
    maxDurationMs: value.maxDurationMs,
    errorCategories: parseErrorCategories(value.errorCategories, message),
    hasData: value.hasData,
  };
}

function parseSummary(value: unknown): ResearchSummary {
  if (
    !isRecord(value) ||
    !isRecord(value.filters) ||
    !isCount(value.attemptCount) ||
    !Array.isArray(value.methods) ||
    !Array.isArray(value.timeline)
  ) {
    throw new ApiError('Research metrics could not be read.', 500);
  }

  const method = value.filters.method;

  if (
    !(
      method === null ||
      isResearchMethod(method)
    ) ||
    !(value.filters.experimentId === null || isUuid(value.filters.experimentId)) ||
    !(value.filters.from === null || isIsoTimestamp(value.filters.from)) ||
    !(value.filters.to === null || isIsoTimestamp(value.filters.to))
  ) {
    throw new ApiError('Research metrics could not be read.', 500);
  }

  const methods = value.methods.map(parseMethodMetrics);
  const seenMethods = new Set(methods.map((entry) => entry.authMethod));

  if (
    methods.length !== RESEARCH_METHODS.length ||
    seenMethods.size !== RESEARCH_METHODS.length
  ) {
    throw new ApiError('Research metrics could not be read.', 500);
  }

  const timeline = value.timeline.map((point) => {
    if (
      !isRecord(point) ||
      typeof point.date !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}$/.test(point.date) ||
      !isRecord(point.counts)
    ) {
      throw new ApiError('Research metrics could not be read.', 500);
    }

    const counts = point.counts;

    if (
      !RESEARCH_METHODS.every((name) => isCount(counts[name]))
    ) {
      throw new ApiError('Research metrics could not be read.', 500);
    }

    return {
      date: point.date,
      counts: {
        PASSWORD: counts.PASSWORD as number,
        PASSWORD_TOTP: counts.PASSWORD_TOTP as number,
        PASSKEY: counts.PASSKEY as number,
      },
    };
  });

  return {
    filters: {
      method,
      experimentId: value.filters.experimentId,
      from: value.filters.from,
      to: value.filters.to,
    },
    attemptCount: value.attemptCount,
    methods,
    timeline,
  };
}

function parseAttempt(value: unknown): ResearchAttempt {
  if (
    !isRecord(value) ||
    !isUuid(value.id) ||
    !isUuid(value.experimentId) ||
    !(value.experimentName === null || typeof value.experimentName === 'string') ||
    !isResearchMethod(value.authMethod) ||
    !isIsoTimestamp(value.startedAt) ||
    !isIsoTimestamp(value.completedAt) ||
    !isCount(value.durationMs) ||
    !isResearchOutcome(value.outcome) ||
    !(
      value.errorCategory === null ||
      isResearchErrorCategory(value.errorCategory)
    )
  ) {
    throw new ApiError('Research attempts could not be read.', 500);
  }

  return {
    id: value.id,
    experimentId: value.experimentId,
    experimentName: value.experimentName,
    authMethod: value.authMethod,
    startedAt: value.startedAt,
    completedAt: value.completedAt,
    durationMs: value.durationMs,
    outcome: value.outcome,
    errorCategory: value.errorCategory,
  };
}

function buildQuery(filters: ResearchFilters): string {
  const params = new URLSearchParams();

  if (filters.method) {
    params.set('method', filters.method);
  }

  if (filters.experimentId) {
    params.set('experimentId', filters.experimentId);
  }

  if (filters.from) {
    params.set('from', filters.from);
  }

  if (filters.to) {
    params.set('to', filters.to);
  }

  const query = params.toString();

  return query.length === 0 ? '' : `?${query}`;
}

export async function createResearchExperiment(
  name: string,
  authMethod: ResearchMethod,
): Promise<ResearchExperiment> {
  const data = await mutateWithCsrf('POST', '/api/research/experiments', {
    name,
    authMethod,
  });

  if (!isRecord(data) || !('experiment' in data)) {
    throw new ApiError('The experiment could not be created.', 500);
  }

  return parseExperiment(data.experiment);
}

export async function listResearchExperiments(): Promise<ResearchExperiment[]> {
  const data = await requestJson('/api/research/experiments');

  if (!isRecord(data) || !Array.isArray(data.experiments)) {
    throw new ApiError('Research experiments could not be read.', 500);
  }

  return data.experiments.map(parseExperiment);
}

export async function recordResearchAttempt(
  experimentId: string,
  attempt: NewResearchAttempt,
): Promise<void> {
  const data = await mutateWithCsrf(
    'POST',
    `/api/research/experiments/${encodeURIComponent(experimentId)}/attempts`,
    attempt,
  );

  if (
    !isRecord(data) ||
    data.status !== 'recorded' ||
    typeof data.duplicate !== 'boolean'
  ) {
    throw new ApiError('The research attempt could not be recorded.', 500);
  }
}

export async function getResearchSummary(
  filters: ResearchFilters = {},
): Promise<ResearchSummary> {
  const data = await requestJson(`/api/research/summary${buildQuery(filters)}`);

  return parseSummary(data);
}

export async function listResearchAttempts(
  filters: ResearchFilters = {},
  page = 1,
  pageSize = 20,
): Promise<ResearchAttemptPage> {
  const query = new URLSearchParams(buildQuery(filters).replace(/^\?/, ''));

  query.set('page', String(page));
  query.set('pageSize', String(pageSize));

  const data = await requestJson(`/api/research/attempts?${query.toString()}`);

  if (
    !isRecord(data) ||
    !Array.isArray(data.attempts) ||
    !isCount(data.page) ||
    data.page < 1 ||
    !isCount(data.pageSize) ||
    data.pageSize < 1 ||
    !isCount(data.total) ||
    !isCount(data.totalPages)
  ) {
    throw new ApiError('Research attempts could not be read.', 500);
  }

  return {
    attempts: data.attempts.map(parseAttempt),
    page: data.page,
    pageSize: data.pageSize,
    total: data.total,
    totalPages: data.totalPages,
  };
}

export async function downloadResearchCsv(
  filters: ResearchFilters = {},
): Promise<{ blob: Blob; filename: string }> {
  let response: Response;

  try {
    response = await fetch(`/api/research/export.csv${buildQuery(filters)}`, {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: {
        Accept: 'text/csv',
      },
    });
  } catch {
    throw new ApiError('The export could not be downloaded.', 0);
  }

  if (!response.ok) {
    let message = 'The export could not be created.';
    let code: string | null = null;

    try {
      const data: unknown = await response.json();

      if (
        isRecord(data) &&
        isRecord(data.error) &&
        typeof data.error.message === 'string'
      ) {
        message = data.error.message;
        code = typeof data.error.code === 'string' ? data.error.code : null;
      }
    } catch {
      // Keep the generic export message.
    }

    throw new ApiError(message, response.status, code);
  }

  const disposition = response.headers.get('content-disposition') ?? '';
  const filenameMatch = /filename="([A-Za-z0-9._-]+)"/.exec(disposition);
  const filename = filenameMatch?.[1] ?? 'research-attempts.csv';

  return {
    blob: await response.blob(),
    filename,
  };
}
