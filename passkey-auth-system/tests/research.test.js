import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import test from 'node:test';

import { createApp } from '../server/app.js';
import { serializeResearchCsv } from '../server/research/csv.js';
import { computeResearchMetrics } from '../server/research/metrics.js';
import { loadSecurityConfig } from '../server/security/config.js';

const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const otherUserId = '2c7d8de0-6e29-4c8b-bb0f-763d4d9a1a2e';
const sessionId = '11111111-1111-4111-8111-111111111111';
const experimentId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const otherExperimentId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const attemptId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const clientAttemptId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';

const sessionToken = randomBytes(32).toString('base64url');
const csrfToken = randomBytes(32).toString('base64url');

const silentLogger = {
  log() {},
  error() {},
};

const authHeaders = {
  Cookie: `passkey_session=${sessionToken}; passkey_session_csrf=${csrfToken}`,
  'X-CSRF-Token': csrfToken,
  'X-Request-Id': 'research_test_123',
  'Content-Type': 'application/json',
};

function experimentRecord({
  id = experimentId,
  ownerId = userId,
  name = 'Password baseline',
  authMethod = 'PASSWORD',
  createdAt = new Date(Date.now() - 60 * 60 * 1000),
  attemptCount = 0,
} = {}) {
  return {
    id,
    userId: ownerId,
    name,
    authMethod,
    createdAt,
    _count: { attempts: attemptCount },
  };
}

function attemptRecord({
  id = attemptId,
  ownerId = userId,
  experiment = experimentId,
  authMethod = 'PASSWORD',
  startedAt = new Date('2026-12-03T10:00:00.000Z'),
  completedAt = new Date('2026-12-03T10:00:02.000Z'),
  durationMs = 2_000,
  outcome = 'SUCCESS',
  errorCategory = null,
  name = 'Password baseline',
} = {}) {
  return {
    id,
    userId: ownerId,
    experimentId: experiment,
    authMethod,
    startedAt,
    completedAt,
    durationMs,
    outcome,
    errorCategory,
    experiment: { name },
    // Sentinels that must never reach an API response.
    publicKey: 'public-key-sentinel',
    credentialId: 'credential-id-sentinel',
    signature: 'signature-sentinel',
    challenge: 'challenge-sentinel',
    tokenHash: 'token-hash-sentinel',
    secretCiphertext: 'secret-ciphertext-sentinel',
    passwordHash: 'password-hash-sentinel',
  };
}

function matchesAttempt(attempt, where) {
  if (where.userId !== undefined && attempt.userId !== where.userId) {
    return false;
  }

  if (
    where.experimentId !== undefined &&
    attempt.experimentId !== where.experimentId
  ) {
    return false;
  }

  if (
    where.authMethod !== undefined &&
    attempt.authMethod !== where.authMethod
  ) {
    return false;
  }

  if (
    where.completedAt?.gte !== undefined &&
    attempt.completedAt.getTime() < where.completedAt.gte.getTime()
  ) {
    return false;
  }

  if (
    where.completedAt?.lte !== undefined &&
    attempt.completedAt.getTime() > where.completedAt.lte.getTime()
  ) {
    return false;
  }

  return true;
}

function createPrisma({
  experiments = [experimentRecord()],
  attempts = [attemptRecord()],
  attemptTotal = null,
  createExperimentError = null,
  createAttemptError = null,
  findManyError = null,
} = {}) {
  const calls = {
    experimentCreate: [],
    experimentFindFirst: [],
    experimentFindMany: [],
    attemptCreate: [],
    attemptFindMany: [],
    attemptCount: [],
  };

  const prisma = {
    session: {
      async findFirst() {
        return { id: sessionId };
      },
      async findUnique() {
        return {
          id: sessionId,
          userId,
          authMethod: 'PASSKEY',
          createdAt: new Date('2026-12-03T09:00:00.000Z'),
          lastSeenAt: new Date('2026-12-03T10:00:00.000Z'),
          idleExpiresAt: new Date('2030-01-01T00:00:00.000Z'),
          expiresAt: new Date('2030-01-01T00:00:00.000Z'),
          user: {
            id: userId,
            email: 'researcher@example.com',
            displayName: 'Researcher',
            status: 'ACTIVE',
          },
        };
      },
    },
    researchExperiment: {
      async create(args) {
        calls.experimentCreate.push(args);

        if (createExperimentError) {
          throw createExperimentError;
        }

        return {
          id: experimentId,
          name: args.data.name,
          authMethod: args.data.authMethod,
          createdAt: new Date(),
        };
      },
      async findFirst(args) {
        calls.experimentFindFirst.push(args);

        return (
          experiments.find(
            (experiment) =>
              experiment.id === args.where.id &&
              experiment.userId === args.where.userId,
          ) ?? null
        );
      },
      async findMany(args) {
        calls.experimentFindMany.push(args);

        if (findManyError) {
          throw findManyError;
        }

        return experiments
          .filter((experiment) => experiment.userId === args.where.userId)
          .map((experiment) => structuredClone(experiment));
      },
    },
    researchAttempt: {
      async create(args) {
        calls.attemptCreate.push(args);

        if (createAttemptError) {
          throw createAttemptError;
        }

        return { id: attemptId };
      },
      async count(args) {
        calls.attemptCount.push(args);

        if (findManyError) {
          throw findManyError;
        }

        return (
          attemptTotal ??
          attempts.filter((attempt) => matchesAttempt(attempt, args.where))
            .length
        );
      },
      async findMany(args) {
        calls.attemptFindMany.push(args);

        if (findManyError) {
          throw findManyError;
        }

        let rows = attempts
          .filter((attempt) => matchesAttempt(attempt, args.where))
          .map((attempt) => structuredClone(attempt));

        if (typeof args.skip === 'number') {
          rows = rows.slice(args.skip);
        }

        if (typeof args.take === 'number') {
          rows = rows.slice(0, args.take);
        }

        return rows;
      },
    },
    async $queryRaw() {
      return [{ id: sessionId }];
    },
    async $transaction(callback) {
      return callback(prisma);
    },
  };

  return { calls, prisma };
}

async function startApp(t, prisma) {
  const config = loadSecurityConfig({ NODE_ENV: 'test' });
  const app = createApp(config, { logger: silentLogger, prisma });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');

  t.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  });

  return `http://127.0.0.1:${server.address().port}`;
}

function validAttemptBody(overrides = {}) {
  const completedAt = new Date();
  const durationMs = 1_500;
  const startedAt = new Date(completedAt.getTime() - durationMs);

  return {
    clientAttemptId,
    authMethod: 'PASSWORD',
    startedAt: startedAt.toISOString(),
    completedAt: completedAt.toISOString(),
    durationMs,
    outcome: 'SUCCESS',
    errorCategory: null,
    ...overrides,
  };
}

test('metrics summarize counts, rates, durations, and UTC timeline', () => {
  const metrics = computeResearchMetrics([
    attemptRecord(),
    attemptRecord({
      id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
      completedAt: new Date('2026-12-03T10:05:00.000Z'),
      durationMs: 3_000,
      outcome: 'FAILURE',
      errorCategory: 'INVALID_CREDENTIALS',
    }),
    attemptRecord({
      id: 'ffffffff-ffff-4fff-8fff-ffffffffffff',
      authMethod: 'PASSKEY',
      completedAt: new Date('2026-12-04T00:30:00.000Z'),
      durationMs: 900,
      outcome: 'ERROR',
    }),
  ]);

  assert.equal(metrics.totalAttempts, 3);
  assert.deepEqual(
    metrics.methods.map((method) => method.authMethod),
    ['PASSWORD', 'PASSWORD_TOTP', 'PASSKEY'],
  );

  const password = metrics.methods[0];
  assert.equal(password.totalAttempts, 2);
  assert.equal(password.successCount, 1);
  assert.equal(password.failureCount, 1);
  assert.equal(password.successRate, 0.5);
  assert.equal(password.failureRate, 0.5);
  assert.equal(password.averageDurationMs, 2_500);
  assert.equal(password.medianDurationMs, 2_500);
  assert.equal(password.minDurationMs, 2_000);
  assert.equal(password.maxDurationMs, 3_000);
  assert.deepEqual(password.errorCategories, {
    INVALID_CREDENTIALS: 1,
  });

  const totp = metrics.methods[1];
  assert.equal(totp.totalAttempts, 0);
  assert.equal(totp.successRate, null);
  assert.equal(totp.hasData, false);

  const passkey = metrics.methods[2];
  assert.equal(passkey.totalAttempts, 1);
  assert.equal(passkey.successCount, 0);
  assert.equal(passkey.errorCount, 1);

  assert.deepEqual(
    metrics.timeline.map((point) => point.date),
    ['2026-12-03', '2026-12-04'],
  );
  assert.equal(metrics.timeline[0].counts.PASSWORD, 2);
  assert.equal(metrics.timeline[1].counts.PASSKEY, 1);
});

test('metrics return explicit empty values for an empty dataset', () => {
  const metrics = computeResearchMetrics([]);

  assert.equal(metrics.totalAttempts, 0);
  assert.deepEqual(metrics.timeline, []);
  assert.equal(metrics.methods.length, 3);

  for (const method of metrics.methods) {
    assert.equal(method.totalAttempts, 0);
    assert.equal(method.successRate, null);
    assert.equal(method.failureRate, null);
    assert.equal(method.averageDurationMs, null);
    assert.equal(method.medianDurationMs, null);
    assert.equal(method.minDurationMs, null);
    assert.equal(method.maxDurationMs, null);
    assert.equal(method.hasData, false);
  }
});

test('CSV export uses en-US UTC timestamps, safe columns, and escaping', () => {
  const csv = serializeResearchCsv([
    {
      experimentId,
      experimentName: 'Name, with "quotes"',
      authMethod: 'PASSWORD',
      completedAt: new Date('2026-12-03T10:00:02.000Z'),
      durationMs: 2_000,
      outcome: 'SUCCESS',
      errorCategory: null,
    },
    {
      experimentId,
      experimentName: '=HYPERLINK("http://example.test")',
      authMethod: 'PASSKEY',
      completedAt: new Date('2026-12-04T01:02:03.000Z'),
      durationMs: 750,
      outcome: 'ERROR',
      errorCategory: 'NETWORK_ERROR',
    },
  ]);

  assert.match(csv, /^"Experiment ID","Experiment name","Authentication method","Attempt timestamp \(UTC\)","Authentication duration \(ms\)","Outcome","Error category"\r\n/);
  assert.match(
    csv,
    /"Name, with ""quotes""","PASSWORD","Dec 3, 2026, 10:00:02 AM UTC","2000","SUCCESS",""/,
  );
  assert.match(
    csv,
    /"'=HYPERLINK\(""http:\/\/example\.test""\)","PASSKEY","Dec 4, 2026, 1:02:03 AM UTC","750","ERROR","NETWORK_ERROR"/,
  );
  assert.equal(csv.includes('password'), false);
  assert.equal(csv.endsWith('\r\n'), true);
});

test('research endpoints require an authenticated session', async (t) => {
  const { calls, prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const requests = [
    ['GET', '/api/research/experiments'],
    ['POST', '/api/research/experiments'],
    ['GET', '/api/research/summary'],
    ['GET', '/api/research/attempts'],
    ['GET', '/api/research/export.csv'],
  ];

  for (const [method, path] of requests) {
    const response = await fetch(`${baseUrl}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      ...(method === 'POST' ? { body: '{}' } : {}),
    });

    assert.equal(response.status, 401, `${method} ${path}`);
  }

  assert.equal(calls.experimentFindMany.length, 0);
  assert.equal(calls.experimentCreate.length, 0);
  assert.equal(calls.attemptFindMany.length, 0);
});

test('research mutations require a matching CSRF token', async (t) => {
  const { calls, prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(`${baseUrl}/api/research/experiments`, {
    method: 'POST',
    headers: {
      Cookie: `passkey_session=${sessionToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ name: 'Study A', authMethod: 'PASSWORD' }),
  });

  assert.equal(response.status, 403);
  assert.equal(calls.experimentCreate.length, 0);
});

test('experiment creation is user-scoped, validated, and returns safe fields', async (t) => {
  const { calls, prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(`${baseUrl}/api/research/experiments`, {
    method: 'POST',
    headers: authHeaders,
    body: JSON.stringify({ name: '  Study A  ', authMethod: 'PASSWORD' }),
  });
  const body = await response.json();

  assert.equal(response.status, 201);
  assert.equal(calls.experimentCreate.length, 1);
  assert.deepEqual(calls.experimentCreate[0].data, {
    userId,
    name: 'Study A',
    authMethod: 'PASSWORD',
  });
  assert.deepEqual(Object.keys(body.experiment).sort(), [
    'attemptCount',
    'authMethod',
    'createdAt',
    'id',
    'name',
  ]);
  assert.equal(body.experiment.attemptCount, 0);
});

test('experiment creation rejects unknown methods and unexpected properties', async (t) => {
  const { calls, prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const bodies = [
    { name: 'Study A', authMethod: 'UNKNOWN' },
    { name: 'Study A', authMethod: 'PASSWORD', userId: otherUserId },
    { name: '   ', authMethod: 'PASSWORD' },
    { name: 'Study A' },
  ];

  for (const body of bodies) {
    const response = await fetch(`${baseUrl}/api/research/experiments`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify(body),
    });

    assert.equal(response.status, 400);
  }

  assert.equal(calls.experimentCreate.length, 0);
});

test('experiment history returns only the current user and hides internal fields', async (t) => {
  const { calls, prisma } = createPrisma({
    experiments: [
      experimentRecord({ attemptCount: 3 }),
      experimentRecord({
        id: otherExperimentId,
        ownerId: otherUserId,
        name: 'Foreign study',
      }),
    ],
  });
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(`${baseUrl}/api/research/experiments`, {
    headers: authHeaders,
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.deepEqual(calls.experimentFindMany[0].where, { userId });
  assert.equal(body.experiments.length, 1);
  assert.equal(body.experiments[0].id, experimentId);
  assert.equal(body.experiments[0].attemptCount, 3);
  assert.deepEqual(Object.keys(body.experiments[0]).sort(), [
    'attemptCount',
    'authMethod',
    'createdAt',
    'id',
    'name',
  ]);
  assert.equal(JSON.stringify(body).includes(otherUserId), false);
});

test('attempt recording is scoped to the session user and experiment method', async (t) => {
  const { calls, prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(
    `${baseUrl}/api/research/experiments/${experimentId}/attempts`,
    {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify(validAttemptBody()),
    },
  );
  const body = await response.json();

  assert.equal(response.status, 201);
  assert.equal(body.status, 'recorded');
  assert.equal(calls.experimentFindFirst[0].where.userId, userId);
  assert.equal(calls.attemptCreate.length, 1);

  const data = calls.attemptCreate[0].data;
  assert.equal(data.userId, userId);
  assert.equal(data.experimentId, experimentId);
  assert.equal(data.authMethod, 'PASSWORD');
  assert.equal(data.clientAttemptId, clientAttemptId);
  assert.equal(data.durationMs, 1_500);
  assert.deepEqual(Object.keys(data).sort(), [
    'authMethod',
    'clientAttemptId',
    'completedAt',
    'durationMs',
    'errorCategory',
    'experimentId',
    'outcome',
    'startedAt',
    'userId',
  ]);
});

test('attempt recording rejects foreign experiments and mismatched methods', async (t) => {
  const { calls, prisma } = createPrisma({
    experiments: [
      experimentRecord(),
      experimentRecord({
        id: otherExperimentId,
        ownerId: otherUserId,
        name: 'Foreign study',
      }),
    ],
  });
  const baseUrl = await startApp(t, prisma);

  const foreignResponse = await fetch(
    `${baseUrl}/api/research/experiments/${otherExperimentId}/attempts`,
    {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify(validAttemptBody()),
    },
  );
  assert.equal(foreignResponse.status, 404);

  const mismatchResponse = await fetch(
    `${baseUrl}/api/research/experiments/${experimentId}/attempts`,
    {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify(validAttemptBody({ authMethod: 'PASSKEY' })),
    },
  );
  assert.equal(mismatchResponse.status, 400);

  assert.equal(calls.attemptCreate.length, 0);
});

test('attempt recording rejects invalid timing, durations, outcomes, and categories', async (t) => {
  const { calls, prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);
  const now = Date.now();
  const startedAt = new Date(now - 1_000).toISOString();
  const completedAt = new Date(now).toISOString();

  const bodies = [
    validAttemptBody({ durationMs: -1 }),
    validAttemptBody({ durationMs: 1_800_001 }),
    validAttemptBody({
      startedAt,
      completedAt,
      durationMs: 600_000,
    }),
    validAttemptBody({ outcome: 'UNKNOWN' }),
    validAttemptBody({ outcome: 'SUCCESS', errorCategory: 'INVALID_TOTP' }),
    validAttemptBody({ outcome: 'CANCELLED', errorCategory: 'INVALID_TOTP' }),
    validAttemptBody({ errorCategory: 'NOT_A_CATEGORY' }),
    validAttemptBody({ completedAt: new Date(now + 10 * 60 * 1000).toISOString() }),
    validAttemptBody({ unexpected: 'field' }),
    validAttemptBody({ clientAttemptId: 'not-a-uuid' }),
  ];

  for (const body of bodies) {
    const response = await fetch(
      `${baseUrl}/api/research/experiments/${experimentId}/attempts`,
      {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify(body),
      },
    );

    assert.equal(response.status, 400);
  }

  assert.equal(calls.attemptCreate.length, 0);
});

test('duplicate client attempt ids are idempotent', async (t) => {
  const duplicateError = Object.assign(new Error('duplicate'), {
    code: 'P2002',
  });
  const { prisma } = createPrisma({ createAttemptError: duplicateError });
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(
    `${baseUrl}/api/research/experiments/${experimentId}/attempts`,
    {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify(validAttemptBody()),
    },
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.status, 'recorded');
  assert.equal(body.duplicate, true);
});

test('research summary applies filters and returns metrics for all methods', async (t) => {
  const { calls, prisma } = createPrisma({
    attempts: [
      attemptRecord(),
      attemptRecord({
        id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
        authMethod: 'PASSKEY',
        completedAt: new Date('2026-12-03T11:00:00.000Z'),
        durationMs: 900,
        outcome: 'FAILURE',
        errorCategory: 'INVALID_PASSKEY',
      }),
    ],
  });
  const baseUrl = await startApp(t, prisma);

  const from = '2026-12-01T00:00:00.000Z';
  const to = '2026-12-03T23:59:59.999Z';
  const response = await fetch(
    `${baseUrl}/api/research/summary?method=PASSKEY&experimentId=${experimentId}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
    { headers: authHeaders },
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(calls.experimentFindFirst[0].where.userId, userId);
  const where = calls.attemptFindMany[0].where;
  assert.equal(where.userId, userId);
  assert.equal(where.experimentId, experimentId);
  assert.equal(where.authMethod, 'PASSKEY');
  assert.equal(where.completedAt.gte.toISOString(), from);
  assert.equal(where.completedAt.lte.toISOString(), to);

  assert.equal(body.attemptCount, 1);
  assert.equal(body.methods.length, 3);
  assert.equal(body.methods[2].authMethod, 'PASSKEY');
  assert.equal(body.methods[2].totalAttempts, 1);
  assert.equal(body.methods[2].failureRate, 1);
});

test('summary rejects foreign experiment filters before querying attempts', async (t) => {
  const { calls, prisma } = createPrisma({
    experiments: [
      experimentRecord({
        id: otherExperimentId,
        ownerId: otherUserId,
        name: 'Foreign study',
      }),
    ],
  });
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(
    `${baseUrl}/api/research/summary?experimentId=${otherExperimentId}`,
    { headers: authHeaders },
  );

  assert.equal(response.status, 404);
  assert.equal(calls.attemptFindMany.length, 0);
});

test('attempt listing returns safe fields and enforces pagination', async (t) => {
  const { calls, prisma } = createPrisma({
    attempts: Array.from({ length: 15 }, () => attemptRecord()),
  });
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(
    `${baseUrl}/api/research/attempts?page=3&pageSize=5&method=PASSWORD`,
    { headers: authHeaders },
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(calls.attemptFindMany[0].skip, 10);
  assert.equal(calls.attemptFindMany[0].take, 5);
  assert.equal(calls.attemptFindMany[0].where.userId, userId);
  assert.equal(calls.attemptFindMany[0].where.authMethod, 'PASSWORD');
  assert.equal(body.page, 3);
  assert.equal(body.pageSize, 5);
  assert.equal(body.total, 15);
  assert.equal(body.totalPages, 3);
  assert.equal(body.attempts.length, 5);

  assert.deepEqual(Object.keys(body.attempts[0]).sort(), [
    'authMethod',
    'completedAt',
    'durationMs',
    'errorCategory',
    'experimentId',
    'experimentName',
    'id',
    'outcome',
    'startedAt',
  ]);

  const serialized = JSON.stringify(body);
  for (const sentinel of [
    'public-key-sentinel',
    'credential-id-sentinel',
    'signature-sentinel',
    'challenge-sentinel',
    'token-hash-sentinel',
    'secret-ciphertext-sentinel',
    'password-hash-sentinel',
  ]) {
    assert.equal(serialized.includes(sentinel), false);
  }
});

test('CSV export applies filters and returns only safe research columns', async (t) => {
  const { calls, prisma } = createPrisma({
    attempts: [
      attemptRecord({
        name: '=HYPERLINK("http://example.test")',
        outcome: 'FAILURE',
        errorCategory: 'INVALID_CREDENTIALS',
      }),
    ],
  });
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(
    `${baseUrl}/api/research/export.csv?method=PASSWORD`,
    { headers: authHeaders },
  );
  const csv = await response.text();

  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /text\/csv/);
  assert.match(
    response.headers.get('content-disposition'),
    /^attachment; filename="research-attempts-\d{4}-\d{2}-\d{2}\.csv"$/,
  );
  assert.equal(calls.attemptFindMany[0].where.userId, userId);
  assert.equal(calls.attemptFindMany[0].where.authMethod, 'PASSWORD');
  assert.match(csv, /"Attempt timestamp \(UTC\)"/);
  assert.match(csv, /"Dec 3, 2026, 10:00:02 AM UTC"/);
  assert.match(csv, /"'=HYPERLINK\(""http:\/\/example\.test""\)"/);
  assert.equal(csv.includes('public-key-sentinel'), false);
  assert.equal(csv.includes('passwordHash'), false);
});

test('research database failures are sanitized as 503 responses', async (t) => {
  const databaseError = new Error('connect ECONNREFUSED 127.0.0.1:5433');
  const { prisma } = createPrisma({
    findManyError: databaseError,
    createExperimentError: databaseError,
  });
  const baseUrl = await startApp(t, prisma);

  const responses = await Promise.all([
    fetch(`${baseUrl}/api/research/experiments`, { headers: authHeaders }),
    fetch(`${baseUrl}/api/research/summary`, { headers: authHeaders }),
    fetch(`${baseUrl}/api/research/attempts`, { headers: authHeaders }),
    fetch(`${baseUrl}/api/research/export.csv`, { headers: authHeaders }),
    fetch(`${baseUrl}/api/research/experiments`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Study A', authMethod: 'PASSWORD' }),
    }),
  ]);

  for (const response of responses) {
    const body = await response.json();
    assert.equal(response.status, 503);
    assert.equal(body.error.code, 'DATABASE_UNAVAILABLE');
    assert.equal(JSON.stringify(body).includes('ECONNREFUSED'), false);
  }
});
