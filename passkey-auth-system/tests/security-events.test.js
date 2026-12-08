import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import test from 'node:test';

import { createApp } from '../server/app.js';
import { loadSecurityConfig } from '../server/security/config.js';

const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const sessionId = '11111111-1111-4111-8111-111111111111';
const eventId = '99999999-9999-4999-8999-999999999999';

const sessionToken = randomBytes(32).toString('base64url');
const csrfToken = randomBytes(32).toString('base64url');

const silentLogger = {
  log() {},
  error() {},
};

function eventRecord({
  id = eventId,
  eventType = 'LOGIN_SUCCEEDED',
  outcome = 'SUCCESS',
  authMethod = 'PASSKEY',
  reasonCode = null,
  createdAt = new Date('2026-12-03T10:00:00.000Z'),
} = {}) {
  return {
    id,
    userId,
    sessionId,
    eventType,
    outcome,
    authMethod,
    reasonCode,
    createdAt,
    // Sentinels that must never reach the API response.
    signature: 'signature-sentinel',
    publicKey: 'public-key-sentinel',
    tokenHash: 'token-hash-sentinel',
    totpSecret: 'totp-secret-sentinel',
  };
}

function createPrisma({ events = [eventRecord()], total = 1 } = {}) {
  const calls = {
    findMany: [],
    count: [],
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
    securityEvent: {
      async count(args) {
        calls.count.push(args);
        return total;
      },
      async findMany(args) {
        calls.findMany.push(args);
        return events.map((event) => structuredClone(event));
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
      server.close((error) => error ? reject(error) : resolve());
    });
  });

  return `http://127.0.0.1:${server.address().port}`;
}

const authHeaders = {
  Cookie: `passkey_session=${sessionToken}; passkey_session_csrf=${csrfToken}`,
  'X-Request-Id': 'events_test_123',
};

test('security events are listed with safe fields and default pagination', async (t) => {
  const { calls, prisma } = createPrisma({ total: 1 });
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(`${baseUrl}/api/security-events`, {
    headers: authHeaders,
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.deepEqual(calls.count[0].where, { userId });
  assert.deepEqual(calls.findMany[0].where, { userId });
  assert.equal(calls.findMany[0].skip, 0);
  assert.equal(calls.findMany[0].take, 20);
  assert.deepEqual(calls.findMany[0].orderBy, [
    { createdAt: 'desc' },
    { id: 'desc' },
  ]);

  assert.equal(body.page, 1);
  assert.equal(body.pageSize, 20);
  assert.equal(body.total, 1);
  assert.equal(body.totalPages, 1);
  assert.equal(body.events.length, 1);

  assert.deepEqual(Object.keys(body.events[0]).sort(), [
    'authMethod',
    'createdAt',
    'description',
    'eventType',
    'id',
    'outcome',
    'reasonCode',
    'sessionId',
  ]);
  assert.equal(body.events[0].description, 'Sign-in succeeded');

  const serialized = JSON.stringify(body);
  for (const sentinel of [
    'signature-sentinel',
    'public-key-sentinel',
    'token-hash-sentinel',
    'totp-secret-sentinel',
  ]) {
    assert.equal(serialized.includes(sentinel), false);
  }
});

test('pagination uses page offsets and reports totals', async (t) => {
  const { calls, prisma } = createPrisma({ events: [eventRecord()], total: 42 });
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(
    `${baseUrl}/api/security-events?page=3&pageSize=5`,
    { headers: authHeaders },
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(calls.findMany[0].skip, 10);
  assert.equal(calls.findMany[0].take, 5);
  assert.equal(body.page, 3);
  assert.equal(body.pageSize, 5);
  assert.equal(body.total, 42);
  assert.equal(body.totalPages, 9);
});

test('event type and date range filters are applied to the query', async (t) => {
  const { calls, prisma } = createPrisma({
    events: [
      eventRecord({
        eventType: 'PASSKEY_REVOKED',
        reasonCode: 'USER_REVOKED_PASSKEY',
        createdAt: new Date('2026-12-02T12:00:00.000Z'),
      }),
    ],
  });
  const baseUrl = await startApp(t, prisma);

  const from = '2026-12-01T00:00:00.000Z';
  const to = '2026-12-03T23:59:59.999Z';
  const response = await fetch(
    `${baseUrl}/api/security-events?eventType=PASSKEY_REVOKED&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
    { headers: authHeaders },
  );
  const body = await response.json();

  assert.equal(response.status, 200);

  const where = calls.findMany[0].where;
  assert.equal(where.userId, userId);
  assert.equal(where.eventType, 'PASSKEY_REVOKED');
  assert.equal(where.createdAt.gte.toISOString(), from);
  assert.equal(where.createdAt.lte.toISOString(), to);

  assert.equal(body.events[0].description, 'Passkey revoked');
  assert.equal(body.events[0].reasonCode, 'USER_REVOKED_PASSKEY');
});

test('invalid filters and pagination are rejected before querying', async (t) => {
  const { calls, prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const invalidQueries = [
    'eventType=UNKNOWN_EVENT',
    'page=0',
    'page=abc',
    'pageSize=0',
    'pageSize=101',
    'from=not-a-date',
    'from=2026-12-03T00:00:00.000Z&to=2026-12-01T00:00:00.000Z',
    'page=1&page=2',
  ];

  for (const query of invalidQueries) {
    const response = await fetch(
      `${baseUrl}/api/security-events?${query}`,
      { headers: authHeaders },
    );
    assert.equal(response.status, 400, query);
  }

  assert.equal(calls.findMany.length, 0);
  assert.equal(calls.count.length, 0);
});

test('security events require an authenticated session', async (t) => {
  const { prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(`${baseUrl}/api/security-events`);
  assert.equal(response.status, 401);
});
