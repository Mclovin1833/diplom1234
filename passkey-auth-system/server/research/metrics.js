export const RESEARCH_METHODS = Object.freeze([
  'PASSWORD',
  'PASSWORD_TOTP',
  'PASSKEY',
]);

export const RESEARCH_OUTCOMES = Object.freeze([
  'SUCCESS',
  'FAILURE',
  'CANCELLED',
  'EXPIRED',
  'ERROR',
]);

export const RESEARCH_ERROR_CATEGORIES = Object.freeze([
  'INVALID_CREDENTIALS',
  'INVALID_TOTP',
  'INVALID_PASSKEY',
  'RATE_LIMITED',
  'USER_CANCELLED',
  'EXPIRED_CHALLENGE',
  'NETWORK_ERROR',
  'SERVER_ERROR',
  'OTHER',
]);

function emptyMethodMetrics(authMethod) {
  return {
    authMethod,
    totalAttempts: 0,
    successCount: 0,
    failureCount: 0,
    cancelledCount: 0,
    expiredCount: 0,
    errorCount: 0,
    successRate: null,
    failureRate: null,
    averageDurationMs: null,
    medianDurationMs: null,
    minDurationMs: null,
    maxDurationMs: null,
    errorCategories: {},
    hasData: false,
    durations: [],
  };
}

function median(sortedValues) {
  if (sortedValues.length === 0) {
    return null;
  }

  const middle = Math.floor(sortedValues.length / 2);

  if (sortedValues.length % 2 === 1) {
    return sortedValues[middle];
  }

  return Math.round(
    (sortedValues[middle - 1] + sortedValues[middle]) / 2,
  );
}

function finalizeMethod(metrics) {
  const { durations, ...rest } = metrics;
  const total = metrics.totalAttempts;

  if (total === 0) {
    return {
      ...rest,
      errorCategories: {},
      hasData: false,
    };
  }

  const sorted = [...durations].sort((left, right) => left - right);
  const sum = sorted.reduce((totalValue, value) => totalValue + value, 0);

  return {
    ...rest,
    successRate: metrics.successCount / total,
    failureRate: metrics.failureCount / total,
    averageDurationMs: Math.round(sum / total),
    medianDurationMs: median(sorted),
    minDurationMs: sorted[0],
    maxDurationMs: sorted[sorted.length - 1],
    errorCategories: Object.fromEntries(
      Object.entries(metrics.errorCategories).sort(
        ([left], [right]) => left.localeCompare(right),
      ),
    ),
    hasData: true,
  };
}

function utcDateKey(value) {
  return new Date(value).toISOString().slice(0, 10);
}

export function computeResearchMetrics(attempts) {
  const methods = new Map(
    RESEARCH_METHODS.map((method) => [
      method,
      emptyMethodMetrics(method),
    ]),
  );
  const timeline = new Map();

  for (const attempt of attempts) {
    const method = methods.get(attempt.authMethod);

    if (method === undefined) {
      continue;
    }

    method.totalAttempts += 1;
    method.durations.push(attempt.durationMs);

    switch (attempt.outcome) {
      case 'SUCCESS':
        method.successCount += 1;
        break;
      case 'FAILURE':
        method.failureCount += 1;
        break;
      case 'CANCELLED':
        method.cancelledCount += 1;
        break;
      case 'EXPIRED':
        method.expiredCount += 1;
        break;
      case 'ERROR':
        method.errorCount += 1;
        break;
      default:
        break;
    }

    if (typeof attempt.errorCategory === 'string') {
      method.errorCategories[attempt.errorCategory] =
        (method.errorCategories[attempt.errorCategory] ?? 0) + 1;
    }

    const date = utcDateKey(attempt.completedAt);
    const bucket =
      timeline.get(date) ??
      {
        date,
        counts: Object.fromEntries(
          RESEARCH_METHODS.map((name) => [name, 0]),
        ),
      };

    bucket.counts[attempt.authMethod] += 1;
    timeline.set(date, bucket);
  }

  const finalized = [...methods.values()].map(finalizeMethod);

  return {
    totalAttempts: finalized.reduce(
      (total, method) => total + method.totalAttempts,
      0,
    ),
    methods: finalized,
    timeline: [...timeline.values()].sort(
      (left, right) => left.date.localeCompare(right.date),
    ),
  };
}
