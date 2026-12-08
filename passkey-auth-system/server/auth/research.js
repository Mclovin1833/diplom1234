import {
  DatabaseUnavailableError,
  HttpError,
  NotFoundError,
  ValidationError,
} from '../security/errors.js';
import { requireInteger, requireString } from '../security/validation.js';

import { serializeResearchCsv } from '../research/csv.js';
import { computeResearchMetrics } from '../research/metrics.js';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AUTH_METHODS = new Set(['PASSWORD', 'PASSWORD_TOTP', 'PASSKEY']);
const OUTCOMES = new Set([
  'SUCCESS',
  'FAILURE',
  'CANCELLED',
  'EXPIRED',
  'ERROR',
]);
const ERROR_CATEGORIES = new Set([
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
const CATEGORIES_BY_OUTCOME = {
  SUCCESS: new Set([null]),
  FAILURE: new Set([
    null,
    'INVALID_CREDENTIALS',
    'INVALID_TOTP',
    'INVALID_PASSKEY',
    'USER_CANCELLED',
    'EXPIRED_CHALLENGE',
    'RATE_LIMITED',
    'NETWORK_ERROR',
    'SERVER_ERROR',
    'OTHER',
  ]),
  CANCELLED: new Set([null, 'USER_CANCELLED', 'OTHER']),
  EXPIRED: new Set([null, 'EXPIRED_CHALLENGE', 'OTHER']),
  ERROR: new Set([
    null,
    'RATE_LIMITED',
    'NETWORK_ERROR',
    'SERVER_ERROR',
    'OTHER',
  ]),
};
const DEFAULT_PAGE_SIZE = 20;
const MAX_PAGE_SIZE = 100;
const MAX_PAGE = 1_000_000;
const MAX_DURATION_MS = 30 * 60 * 1000;
const TIMESTAMP_TOLERANCE_MS = 5 * 60 * 1000;

function requireExactProperties(value, expectedProperties) {
  if (
    typeof value !== 'object' ||
    value === null ||
    Array.isArray(value)
  ) {
    throw new ValidationError();
  }

  const actualProperties = Object.keys(value).sort();
  const expected = [...expectedProperties].sort();

  if (
    actualProperties.length !== expected.length ||
    actualProperties.some(
      (property, index) => property !== expected[index],
    )
  ) {
    throw new ValidationError();
  }

  return value;
}

function parseUuid(value) {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value)) {
    throw new ValidationError();
  }

  return value.toLowerCase();
}

function parseAuthMethod(value) {
  if (typeof value !== 'string' || !AUTH_METHODS.has(value)) {
    throw new ValidationError();
  }

  return value;
}

function parseOutcome(value) {
  if (typeof value !== 'string' || !OUTCOMES.has(value)) {
    throw new ValidationError();
  }

  return value;
}

function parseErrorCategory(value) {
  if (value === null) {
    return null;
  }

  if (typeof value !== 'string' || !ERROR_CATEGORIES.has(value)) {
    throw new ValidationError();
  }

  return value;
}

function parseTimestamp(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 40
  ) {
    throw new ValidationError();
  }

  const parsed = new Date(value);

  if (Number.isNaN(parsed.getTime())) {
    throw new ValidationError();
  }

  return parsed;
}

function parsePositiveInteger(value, { fallback, maximum }) {
  if (value === undefined) {
    return fallback;
  }

  if (typeof value !== 'string' || !/^[1-9]\d*$/.test(value)) {
    throw new ValidationError();
  }

  const parsed = Number(value);

  if (!Number.isSafeInteger(parsed) || parsed > maximum) {
    throw new ValidationError();
  }

  return parsed;
}

function parseFilters(request) {
  const methodValue = request.query.method;
  const experimentIdValue = request.query.experimentId;
  const fromValue = request.query.from;
  const toValue = request.query.to;
  const method =
    methodValue === undefined ? null : parseAuthMethod(methodValue);
  const experimentId =
    experimentIdValue === undefined
      ? null
      : parseUuid(experimentIdValue);
  const from =
    fromValue === undefined ? null : parseTimestamp(fromValue);
  const to = toValue === undefined ? null : parseTimestamp(toValue);

  if (from !== null && to !== null && from.getTime() > to.getTime()) {
    throw new ValidationError();
  }

  return { method, experimentId, from, to };
}

function researchUnavailable() {
  return new DatabaseUnavailableError(
    'Research data is temporarily unavailable',
  );
}

function mapResearchError(error) {
  return error instanceof HttpError ? error : researchUnavailable();
}

function serializeExperiment(experiment) {
  return {
    id: experiment.id,
    name: experiment.name,
    authMethod: experiment.authMethod,
    createdAt: new Date(experiment.createdAt).toISOString(),
    attemptCount: experiment._count?.attempts ?? 0,
  };
}

function serializeAttempt(attempt) {
  return {
    id: attempt.id,
    experimentId: attempt.experimentId,
    experimentName: attempt.experiment?.name ?? null,
    authMethod: attempt.authMethod,
    startedAt: new Date(attempt.startedAt).toISOString(),
    completedAt: new Date(attempt.completedAt).toISOString(),
    durationMs: attempt.durationMs,
    outcome: attempt.outcome,
    errorCategory: attempt.errorCategory ?? null,
  };
}

function validateAttemptTiming({ startedAt, completedAt, durationMs }) {
  if (completedAt.getTime() < startedAt.getTime()) {
    throw new ValidationError();
  }

  if (
    durationMs < 0 ||
    durationMs > MAX_DURATION_MS ||
    completedAt.getTime() - startedAt.getTime() > MAX_DURATION_MS
  ) {
    throw new ValidationError();
  }

  const wallClockDuration =
    completedAt.getTime() - startedAt.getTime();

  if (
    Math.abs(wallClockDuration - durationMs) >
    TIMESTAMP_TOLERANCE_MS
  ) {
    throw new ValidationError();
  }
}

export function createResearchHandlers(_config, { prisma } = {}) {
  if (!prisma) {
    throw new Error('Research handlers require Prisma.');
  }

  async function findOwnedExperiment(userId, experimentId) {
    return prisma.researchExperiment.findFirst({
      where: {
        id: experimentId,
        userId,
      },
      select: {
        id: true,
        userId: true,
        name: true,
        authMethod: true,
        createdAt: true,
      },
    });
  }

  async function requireOwnedExperiment(userId, experimentId) {
    const experiment = await findOwnedExperiment(userId, experimentId);

    if (experiment === null) {
      throw new NotFoundError();
    }

    return experiment;
  }

  async function createExperiment(request, response, next) {
    let name;
    let authMethod;

    try {
      const body = requireExactProperties(request.body, [
        'name',
        'authMethod',
      ]);

      name = requireString(body.name, { maxLength: 120 });
      authMethod = parseAuthMethod(body.authMethod);
    } catch (error) {
      next(error);
      return;
    }

    let experiment;

    try {
      experiment = await prisma.researchExperiment.create({
        data: {
          userId: request.user.id,
          name,
          authMethod,
        },
        select: {
          id: true,
          name: true,
          authMethod: true,
          createdAt: true,
        },
      });
    } catch {
      next(researchUnavailable());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(201).json({
      experiment: serializeExperiment(experiment),
    });
  }

  async function listExperiments(request, response, next) {
    let experiments;

    try {
      experiments = await prisma.researchExperiment.findMany({
        where: {
          userId: request.user.id,
        },
        select: {
          id: true,
          name: true,
          authMethod: true,
          createdAt: true,
          _count: {
            select: {
              attempts: true,
            },
          },
        },
        orderBy: [
          { createdAt: 'desc' },
          { id: 'desc' },
        ],
      });
    } catch {
      next(researchUnavailable());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      experiments: experiments.map(serializeExperiment),
    });
  }

  async function recordAttempt(request, response, next) {
    let experimentId;
    let clientAttemptId;
    let authMethod;
    let startedAt;
    let completedAt;
    let durationMs;
    let outcome;
    let errorCategory;

    try {
      experimentId = parseUuid(request.params.experimentId);
      const body = requireExactProperties(request.body, [
        'clientAttemptId',
        'authMethod',
        'startedAt',
        'completedAt',
        'durationMs',
        'outcome',
        'errorCategory',
      ]);

      clientAttemptId = parseUuid(body.clientAttemptId);
      authMethod = parseAuthMethod(body.authMethod);
      startedAt = parseTimestamp(body.startedAt);
      completedAt = parseTimestamp(body.completedAt);
      durationMs = requireInteger(body.durationMs, {
        minimum: 0,
        maximum: MAX_DURATION_MS,
      });
      outcome = parseOutcome(body.outcome);
      errorCategory = parseErrorCategory(body.errorCategory);

      if (!CATEGORIES_BY_OUTCOME[outcome].has(errorCategory)) {
        throw new ValidationError();
      }

      validateAttemptTiming({ startedAt, completedAt, durationMs });
    } catch (error) {
      next(error);
      return;
    }

    let experiment;

    try {
      experiment = await requireOwnedExperiment(
        request.user.id,
        experimentId,
      );
    } catch (error) {
      next(mapResearchError(error));
      return;
    }

    if (experiment.authMethod !== authMethod) {
      next(new ValidationError());
      return;
    }

    const experimentStartedAt = new Date(experiment.createdAt).getTime();
    const now = Date.now();

    if (
      startedAt.getTime() <
        experimentStartedAt - TIMESTAMP_TOLERANCE_MS ||
      completedAt.getTime() > now + TIMESTAMP_TOLERANCE_MS
    ) {
      next(new ValidationError());
      return;
    }

    let created;

    try {
      created = await prisma.researchAttempt.create({
        data: {
          experimentId,
          userId: request.user.id,
          authMethod,
          clientAttemptId,
          startedAt,
          completedAt,
          durationMs,
          outcome,
          errorCategory,
        },
        select: {
          id: true,
        },
      });
    } catch (error) {
      if (error?.code === 'P2002') {
        response.setHeader('Cache-Control', 'no-store');
        response.status(200).json({
          status: 'recorded',
          duplicate: true,
        });
        return;
      }

      next(researchUnavailable());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(201).json({
      status: 'recorded',
      duplicate: false,
      attemptId: created.id,
    });
  }

  async function loadFilteredAttempts(request, select) {
    const filters = parseFilters(request);

    if (filters.experimentId !== null) {
      await requireOwnedExperiment(
        request.user.id,
        filters.experimentId,
      );
    }

    const where = {
      userId: request.user.id,
      ...(filters.experimentId === null
        ? {}
        : { experimentId: filters.experimentId }),
      ...(filters.method === null
        ? {}
        : { authMethod: filters.method }),
      ...(filters.from === null && filters.to === null
        ? {}
        : {
            completedAt: {
              ...(filters.from === null
                ? {}
                : { gte: filters.from }),
              ...(filters.to === null ? {} : { lte: filters.to }),
            },
          }),
    };

    let attempts;

    try {
      attempts = await prisma.researchAttempt.findMany({
        where,
        select,
        orderBy: [
          { completedAt: 'desc' },
          { id: 'desc' },
        ],
      });
    } catch {
      throw researchUnavailable();
    }

    return { filters, where, attempts };
  }

  async function summary(request, response, next) {
    let result;

    try {
      result = await loadFilteredAttempts(request, {
        authMethod: true,
        outcome: true,
        errorCategory: true,
        durationMs: true,
        startedAt: true,
        completedAt: true,
      });
    } catch (error) {
      next(mapResearchError(error));
      return;
    }

    const metrics = computeResearchMetrics(result.attempts);

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      filters: {
        method: result.filters.method,
        experimentId: result.filters.experimentId,
        from:
          result.filters.from === null
            ? null
            : result.filters.from.toISOString(),
        to:
          result.filters.to === null
            ? null
            : result.filters.to.toISOString(),
      },
      attemptCount: metrics.totalAttempts,
      methods: metrics.methods,
      timeline: metrics.timeline,
    });
  }

  async function listAttempts(request, response, next) {
    let page;
    let pageSize;
    let filters;
    let where;

    try {
      page = parsePositiveInteger(request.query.page, {
        fallback: 1,
        maximum: MAX_PAGE,
      });
      pageSize = parsePositiveInteger(request.query.pageSize, {
        fallback: DEFAULT_PAGE_SIZE,
        maximum: MAX_PAGE_SIZE,
      });
      filters = parseFilters(request);

      if (filters.experimentId !== null) {
        await requireOwnedExperiment(
          request.user.id,
          filters.experimentId,
        );
      }

      where = {
        userId: request.user.id,
        ...(filters.experimentId === null
          ? {}
          : { experimentId: filters.experimentId }),
        ...(filters.method === null
          ? {}
          : { authMethod: filters.method }),
        ...(filters.from === null && filters.to === null
          ? {}
          : {
              completedAt: {
                ...(filters.from === null
                  ? {}
                  : { gte: filters.from }),
                ...(filters.to === null
                  ? {}
                  : { lte: filters.to }),
              },
            }),
      };
    } catch (error) {
      next(mapResearchError(error));
      return;
    }

    let total;
    let attempts;

    try {
      [total, attempts] = await Promise.all([
        prisma.researchAttempt.count({ where }),
        prisma.researchAttempt.findMany({
          where,
          select: {
            id: true,
            experimentId: true,
            authMethod: true,
            startedAt: true,
            completedAt: true,
            durationMs: true,
            outcome: true,
            errorCategory: true,
            experiment: {
              select: {
                name: true,
              },
            },
          },
          orderBy: [
            { completedAt: 'desc' },
            { id: 'desc' },
          ],
          skip: (page - 1) * pageSize,
          take: pageSize,
        }),
      ]);
    } catch {
      next(researchUnavailable());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      attempts: attempts.map(serializeAttempt),
      page,
      pageSize,
      total,
      totalPages: total === 0 ? 0 : Math.ceil(total / pageSize),
    });
  }

  async function exportCsv(request, response, next) {
    let result;

    try {
      result = await loadFilteredAttempts(request, {
        experimentId: true,
        authMethod: true,
        completedAt: true,
        durationMs: true,
        outcome: true,
        errorCategory: true,
        experiment: {
          select: {
            name: true,
          },
        },
      });
    } catch (error) {
      next(mapResearchError(error));
      return;
    }

    const csv = serializeResearchCsv(
      result.attempts.map((attempt) => ({
        experimentId: attempt.experimentId,
        experimentName: attempt.experiment.name,
        authMethod: attempt.authMethod,
        completedAt: attempt.completedAt,
        durationMs: attempt.durationMs,
        outcome: attempt.outcome,
        errorCategory: attempt.errorCategory,
      })),
    );

    response.setHeader('Content-Type', 'text/csv; charset=utf-8');
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="research-attempts-${new Date().toISOString().slice(0, 10)}.csv"`,
    );
    response.setHeader('Cache-Control', 'no-store');
    response.status(200).send(csv);
  }

  return {
    createExperiment,
    exportCsv,
    listAttempts,
    listExperiments,
    recordAttempt,
    summary,
  };
}
