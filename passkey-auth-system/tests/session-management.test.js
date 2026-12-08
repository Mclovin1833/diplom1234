import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import test from 'node:test';

import { createApp } from '../server/app.js';
import { loadSecurityConfig } from '../server/security/config.js';

const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const otherUserId = '2f6d62d6-3c0f-4e85-a17b-6f9e55c1b8d3';
const currentSessionId = '11111111-1111-4111-8111-111111111111';
const otherSessionId = '22222222-2222-4222-8222-222222222222';
const secondSessionId = '33333333-3333-4333-8333-333333333333';
const foreignSessionId = '44444444-4444-4444-8444-444444444444';
const revokedSessionId = '55555555-5555-4555-8555-555555555555';
const expiredSessionId = '66666666-6666-4666-8666-666666666666';

const sessionToken = randomBytes(32).toString('base64url');
const csrfToken = randomBytes(32).toString('base64url');

const silentLogger = {
  log() {},
  error() {},
};

function sessionRecord({
  id = currentSessionId,
  recordUserId = userId,
  authMethod = 'PASSKEY',
  createdAt = new Date('2026-12-03T10:00:00.000Z'),
  lastSeenAt = new Date('2026-12-03T10:10:00.000Z'),
  idleExpiresAt = new Date('2030-01-01T00:00:00.000Z'),
  expiresAt = new Date('2030-01-01T00:00:00.000Z'),
  revokedAt = null,
} = {}) {
  return {
    id,
    userId: recordUserId,
    authMethod,
    createdAt,
    lastSeenAt,
    idleExpiresAt,
    expiresAt,
    revokedAt,
    revocationReason: null,
    user: {
      id: recordUserId,
      email: recordUserId === userId ? 'researcher@example.com' : 'other@example.com',
      displayName: recordUserId === userId ? 'Researcher' : 'Other User',
      status: 'ACTIVE',
      deletedAt: null,
    },
  };
}

function matchesWhere(record, where) {
  if (where.userId !== undefined && record.userId !== where.userId) {
    return false;
  }

  if (where.id !== undefined) {
    if (typeof where.id === 'string') {
      if (record.id !== where.id) {
        return false;
      }
    } else if (where.id.not !== undefined && record.id === where.id.not) {
      return false;
    }
  }

  if (where.revokedAt === null && record.revokedAt !== null) {
    return false;
  }

  for (const field of ['expiresAt', 'idleExpiresAt']) {
    if (
      where[field]?.gt instanceof Date &&
      !(record[field] instanceof Date && record[field].getTime() > where[field].gt.getTime())
    ) {
      return false;
    }
  }

  if (where.user) {
    if (
      where.user.status !== undefined &&
      record.user.status !== where.user.status
    ) {
      return false;
    }

    if (
      where.user.deletedAt === null &&
      record.user.deletedAt !== null
    ) {
      return false;
    }
  }

  return true;
}

function createPrisma({
  current = sessionRecord(),
  sessions = [],
  lookupSucceeds = true,
  updateSucceeds = true,
} = {}) {
  const currentRecord = structuredClone(current);
  const records = [currentRecord, ...sessions.map((record) => structuredClone(record))];
  const calls = {
    findFirst: [],
    findUnique: [],
    findMany: [],
    rawUpdates: [],
    updateMany: [],
    events: [],
    transactions: 0,
  };

  const prisma = {
    session: {
      async findFirst(args) {
        calls.findFirst.push(args);

        const record = records.find((item) => item.id === currentRecord.id);
        const now = Date.now();
        const eligible = lookupSucceeds &&
          record !== undefined &&
          record.revokedAt === null &&
          record.expiresAt.getTime() > now &&
          record.idleExpiresAt.getTime() > now &&
          record.user.status === 'ACTIVE' &&
          record.user.deletedAt === null;

        return eligible ? { id: record.id } : null;
      },
      async findUnique(args) {
        calls.findUnique.push(args);

        return records.find((item) => item.id === args.where.id) ?? null;
      },
      async findMany(args) {
        calls.findMany.push(args);

        return records
          .filter((record) => matchesWhere(record, args.where))
          .sort((left, right) => right.lastSeenAt.getTime() - left.lastSeenAt.getTime());
      },
      async updateMany(args) {
        calls.updateMany.push(args);

        let count = 0;

        for (const record of records) {
          if (!matchesWhere(record, args.where)) {
            continue;
          }

          record.revokedAt = args.data.revokedAt;
          record.revocationReason = args.data.revocationReason;
          count += 1;
        }

        return { count };
      },
    },
    securityEvent: {
      async create(args) {
        calls.events.push(args.data);
        return { id: `event-${calls.events.length}`, ...args.data };
      },
    },
    async $queryRaw(strings, ...values) {
      calls.rawUpdates.push({ sql: strings.join('?'), values });

      const record = records.find((item) => item.id === currentRecord.id);
      const eligible = updateSucceeds &&
        record !== undefined &&
        record.revokedAt === null &&
        record.expiresAt.getTime() > Date.now() &&
        record.idleExpiresAt.getTime() > Date.now() &&
        record.user.status === 'ACTIVE' &&
        record.user.deletedAt === null;

      return eligible ? [{ id: record.id }] : [];
    },
    async $transaction(callback) {
      calls.transactions += 1;
      return callback(prisma);
    },
  };

  return { calls, prisma, records };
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

  return {
    baseUrl: `http://127.0.0.1:${server.address().port}`,
    config,
  };
}

function authHeaders({
  token = sessionToken,
  csrf = csrfToken,
  sendCsrfCookie = true,
  sendCsrfHeader = true,
} = {}) {
  const cookieParts = [`passkey_session=${token}`];

  if (csrf !== null && sendCsrfCookie) {
    cookieParts.push(`passkey_session_csrf=${csrf}`);
  }

  const headers = {
    Cookie: cookieParts.join('; '),
    'X-Request-Id': 'session_test_123',
  };

  if (csrf !== null && sendCsrfHeader) {
    headers['X-CSRF-Token'] = csrf;
  }

  return headers;
}

function request(baseUrl, path, { method = 'GET', headers = {} } = {}) {
  return fetch(`${baseUrl}${path}`, { method, headers });
}

async function readJson(response) {
  return response.status === 204 ? null : response.json();
}

function setCookies(response) {
  return typeof response.headers.getSetCookie === 'function'
    ? response.headers.getSetCookie()
    : [response.headers.get('set-cookie')].filter(Boolean);
}

function findCookie(lines, name) {
  return lines.find((line) => line.startsWith(`${name}=`));
}

function revocationEvents(calls) {
  return calls.events.filter((event) => event.eventType === 'SESSION_REVOKED');
}

test('logout revokes the current session, records an event, and clears both cookies', async (t) => {
  const { calls, prisma, records } = createPrisma();
  const { baseUrl } = await startApp(t, prisma);

  const response = await request(baseUrl, '/api/auth/logout', {
    method: 'POST',
    headers: authHeaders(),
  });

  assert.equal(response.status, 204);
  assert.equal(await response.text(), '');

  const current = records.find((record) => record.id === currentSessionId);
  assert.ok(current.revokedAt instanceof Date);
  assert.equal(current.revocationReason, 'LOGOUT');

  assert.equal(calls.events.length, 1);
  assert.deepEqual(calls.events[0], {
    userId,
    sessionId: currentSessionId,
    eventType: 'LOGOUT_SUCCEEDED',
    authMethod: 'PASSKEY',
    outcome: 'SUCCESS',
    reasonCode: 'USER_LOGOUT',
  });

  const cookies = setCookies(response);
  const sessionCookie = findCookie(cookies, 'passkey_session');
  const csrfCookie = findCookie(cookies, 'passkey_session_csrf');

  assert.ok(sessionCookie);
  assert.match(sessionCookie, /HttpOnly/);
  assert.match(sessionCookie, /Max-Age=0/);
  assert.doesNotMatch(sessionCookie, new RegExp(sessionToken));

  assert.ok(csrfCookie);
  assert.doesNotMatch(csrfCookie, /HttpOnly/);
  assert.match(csrfCookie, /Max-Age=0/);
  assert.doesNotMatch(csrfCookie, new RegExp(csrfToken));
});

test('repeated logout remains idempotent and does not create another event', async (t) => {
  const { calls, prisma, records } = createPrisma();
  const { baseUrl } = await startApp(t, prisma);

  const first = await request(baseUrl, '/api/auth/logout', {
    method: 'POST',
    headers: authHeaders(),
  });
  assert.equal(first.status, 204);

  const second = await request(baseUrl, '/api/auth/logout', {
    method: 'POST',
    headers: authHeaders(),
  });

  assert.equal(second.status, 204);
  assert.equal(calls.events.length, 1);
  assert.equal(records.find((record) => record.id === currentSessionId).revocationReason, 'LOGOUT');
  assert.ok(findCookie(setCookies(second), 'passkey_session'));

  const withoutSession = await request(baseUrl, '/api/auth/logout', {
    method: 'POST',
  });

  assert.equal(withoutSession.status, 204);
  assert.equal(setCookies(withoutSession).length, 0);
  assert.equal(calls.events.length, 1);
});

test('invalid and revoked sessions cannot access session management endpoints', async (t) => {
  const { calls, prisma } = createPrisma();
  const { baseUrl } = await startApp(t, prisma);

  const missing = await request(baseUrl, '/api/sessions');
  assert.equal(missing.status, 401);
  assert.equal((await missing.json()).error.code, 'UNAUTHORIZED');
  assert.equal(calls.findFirst.length, 0);

  const malformed = await request(baseUrl, '/api/sessions', {
    headers: { Cookie: 'passkey_session=short' },
  });
  assert.equal(malformed.status, 401);
  assert.equal(calls.findFirst.length, 0);

  const revokedPrisma = createPrisma({
    current: sessionRecord({ revokedAt: new Date('2026-12-03T11:00:00.000Z') }),
  });
  const revokedApp = await startApp(t, revokedPrisma.prisma);
  const revoked = await request(revokedApp.baseUrl, '/api/sessions', {
    headers: authHeaders(),
  });

  assert.equal(revoked.status, 401);
  assert.equal((await revoked.json()).error.code, 'UNAUTHORIZED');
  assert.equal(revokedPrisma.calls.findFirst.length, 1);
});

test('expired sessions and sessions expiring during validation are rejected', async (t) => {
  const expiredPrisma = createPrisma({
    current: sessionRecord({
      expiresAt: new Date('2020-01-01T00:00:00.000Z'),
    }),
  });
  const expiredApp = await startApp(t, expiredPrisma.prisma);
  const expired = await request(expiredApp.baseUrl, '/api/sessions', {
    headers: authHeaders(),
  });

  assert.equal(expired.status, 401);
  assert.equal((await expired.json()).error.code, 'UNAUTHORIZED');
  assert.equal(expiredPrisma.calls.rawUpdates.length, 0);

  const racingPrisma = createPrisma({ updateSucceeds: false });
  const racingApp = await startApp(t, racingPrisma.prisma);
  const racing = await request(racingApp.baseUrl, '/api/sessions', {
    headers: authHeaders(),
  });

  assert.equal(racing.status, 401);
  assert.equal((await racing.json()).error.code, 'UNAUTHORIZED');
  assert.equal(racingPrisma.calls.rawUpdates.length, 1);
});

test('session listing returns safe metadata and marks only the current session', async (t) => {
  const { prisma } = createPrisma({
    sessions: [
      sessionRecord({
        id: otherSessionId,
        lastSeenAt: new Date('2026-12-03T10:05:00.000Z'),
      }),
      sessionRecord({
        id: foreignSessionId,
        recordUserId: otherUserId,
        lastSeenAt: new Date('2026-12-03T10:07:00.000Z'),
      }),
      sessionRecord({
        id: revokedSessionId,
        revokedAt: new Date('2026-12-03T10:08:00.000Z'),
        lastSeenAt: new Date('2026-12-03T10:08:00.000Z'),
      }),
      sessionRecord({
        id: expiredSessionId,
        expiresAt: new Date('2020-01-01T00:00:00.000Z'),
        lastSeenAt: new Date('2026-12-03T10:09:00.000Z'),
      }),
    ],
  });
  const { baseUrl } = await startApp(t, prisma);

  const response = await request(baseUrl, '/api/sessions', {
    headers: authHeaders(),
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(Array.isArray(body.sessions), true);
  assert.equal(body.sessions.length, 2);
  assert.deepEqual(body.sessions, [
    {
      id: currentSessionId,
      authMethod: 'PASSKEY',
      createdAt: '2026-12-03T10:00:00.000Z',
      lastSeenAt: '2026-12-03T10:10:00.000Z',
      idleExpiresAt: '2030-01-01T00:00:00.000Z',
      expiresAt: '2030-01-01T00:00:00.000Z',
      current: true,
    },
    {
      id: otherSessionId,
      authMethod: 'PASSKEY',
      createdAt: '2026-12-03T10:00:00.000Z',
      lastSeenAt: '2026-12-03T10:05:00.000Z',
      idleExpiresAt: '2030-01-01T00:00:00.000Z',
      expiresAt: '2030-01-01T00:00:00.000Z',
      current: false,
    },
  ]);

  for (const session of body.sessions) {
    assert.deepEqual(Object.keys(session).sort(), [
      'authMethod',
      'createdAt',
      'current',
      'expiresAt',
      'id',
      'idleExpiresAt',
      'lastSeenAt',
    ]);
    assert.equal('tokenHash' in session, false);
    assert.equal('userId' in session, false);
  }
});

test('revoking one owned session records one event and leaves the current session active', async (t) => {
  const { calls, prisma, records } = createPrisma({
    sessions: [sessionRecord({ id: otherSessionId })],
  });
  const { baseUrl } = await startApp(t, prisma);

  const response = await request(baseUrl, `/api/sessions/${otherSessionId}/revoke`, {
    method: 'POST',
    headers: authHeaders(),
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.deepEqual(body, {
    status: 'revoked',
    sessionId: otherSessionId,
  });
  assert.equal('tokenHash' in body, false);
  assert.equal(setCookies(response).length, 0);

  const other = records.find((record) => record.id === otherSessionId);
  assert.ok(other.revokedAt instanceof Date);
  assert.equal(other.revocationReason, 'SECURITY_EVENT');

  const current = records.find((record) => record.id === currentSessionId);
  assert.equal(current.revokedAt, null);

  assert.deepEqual(revocationEvents(calls), [{
    userId,
    sessionId: otherSessionId,
    eventType: 'SESSION_REVOKED',
    authMethod: 'PASSKEY',
    outcome: 'SUCCESS',
    reasonCode: 'USER_REVOKED_SESSION',
  }]);

  const update = calls.updateMany[0];
  assert.equal(update.where.userId, userId);
  assert.equal(update.where.id, otherSessionId);
  assert.equal(update.data.revocationReason, 'SECURITY_EVENT');
});

test('another user session cannot be revoked and is reported as not found', async (t) => {
  const { calls, prisma, records } = createPrisma({
    sessions: [
      sessionRecord({
        id: foreignSessionId,
        recordUserId: otherUserId,
      }),
    ],
  });
  const { baseUrl } = await startApp(t, prisma);

  const response = await request(baseUrl, `/api/sessions/${foreignSessionId}/revoke`, {
    method: 'POST',
    headers: authHeaders(),
  });
  const body = await response.json();

  assert.equal(response.status, 404);
  assert.equal(body.error.code, 'NOT_FOUND');
  assert.equal(body.error.requestId, 'session_test_123');
  assert.equal(records.find((record) => record.id === foreignSessionId).revokedAt, null);
  assert.equal(calls.events.length, 0);
  assert.equal(setCookies(response).length, 0);
});

test('revoking all other sessions preserves the current session and skips foreign, expired, and revoked sessions', async (t) => {
  const { calls, prisma, records } = createPrisma({
    sessions: [
      sessionRecord({ id: otherSessionId }),
      sessionRecord({ id: secondSessionId }),
      sessionRecord({
        id: foreignSessionId,
        recordUserId: otherUserId,
      }),
      sessionRecord({
        id: revokedSessionId,
        revokedAt: new Date('2026-12-03T10:08:00.000Z'),
      }),
      sessionRecord({
        id: expiredSessionId,
        expiresAt: new Date('2020-01-01T00:00:00.000Z'),
      }),
    ],
  });
  const { baseUrl } = await startApp(t, prisma);

  const response = await request(baseUrl, '/api/sessions/revoke-others', {
    method: 'POST',
    headers: authHeaders(),
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.deepEqual(body, {
    status: 'revoked',
    count: 2,
  });
  assert.equal(setCookies(response).length, 0);

  assert.equal(records.find((record) => record.id === currentSessionId).revokedAt, null);
  assert.ok(records.find((record) => record.id === otherSessionId).revokedAt instanceof Date);
  assert.ok(records.find((record) => record.id === secondSessionId).revokedAt instanceof Date);
  assert.equal(records.find((record) => record.id === foreignSessionId).revokedAt, null);
  assert.ok(records.find((record) => record.id === revokedSessionId).revokedAt instanceof Date);
  assert.equal(records.find((record) => record.id === expiredSessionId).revokedAt, null);

  assert.deepEqual(
    revocationEvents(calls).map((event) => event.sessionId).sort(),
    [otherSessionId, secondSessionId].sort(),
  );
  assert.equal(revocationEvents(calls).length, 2);
});

for (const operation of ['logout', 'revoke']) {
  test(`${operation} requires a matching CSRF cookie and header`, async (t) => {
    const { calls, prisma, records } = createPrisma({
      sessions: [sessionRecord({ id: otherSessionId })],
    });
    const { baseUrl } = await startApp(t, prisma);

    const path = operation === 'logout'
      ? '/api/auth/logout'
      : `/api/sessions/${otherSessionId}/revoke`;
    const response = await request(baseUrl, path, {
      method: 'POST',
      headers: authHeaders({ csrf: null }),
    });
    const body = await response.json();

    assert.equal(response.status, 403);
    assert.equal(body.error.code, 'CSRF_REJECTED');
    assert.equal(body.error.requestId, 'session_test_123');
    assert.equal(setCookies(response).length, 0);

    assert.equal(records.find((record) => record.id === currentSessionId).revokedAt, null);
    assert.equal(records.find((record) => record.id === otherSessionId).revokedAt, null);
    assert.equal(revocationEvents(calls).length, 0);
    assert.equal(
      calls.events.filter((event) => event.eventType === 'CSRF_REJECTED').length,
      1,
    );
    assert.deepEqual(calls.events[0], {
      userId,
      sessionId: currentSessionId,
      eventType: 'CSRF_REJECTED',
      authMethod: 'PASSKEY',
      outcome: 'DENIED',
      reasonCode: 'CSRF_TOKEN_INVALID',
    });
  });
}

test('CSRF cookies are usable without HttpOnly and the token endpoint reuses an existing token', async (t) => {
  const { prisma } = createPrisma();
  const { baseUrl } = await startApp(t, prisma);

  const response = await request(baseUrl, '/api/auth/csrf', {
    headers: authHeaders(),
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.csrfToken, csrfToken);

  const csrfCookie = findCookie(setCookies(response), 'passkey_session_csrf');
  assert.ok(csrfCookie);
  assert.match(csrfCookie, new RegExp(`^passkey_session_csrf=${csrfToken};`));
  assert.doesNotMatch(csrfCookie, /HttpOnly/);
  assert.match(csrfCookie, /SameSite=strict/);
  assert.match(csrfCookie, /Max-Age=\d+/);
});

test('malformed session ids are rejected before database updates', async (t) => {
  const { calls, prisma } = createPrisma();
  const { baseUrl } = await startApp(t, prisma);

  const response = await request(baseUrl, '/api/sessions/not-a-uuid/revoke', {
    method: 'POST',
    headers: authHeaders(),
  });
  const body = await response.json();

  assert.equal(response.status, 400);
  assert.equal(body.error.code, 'VALIDATION_ERROR');
  assert.equal(calls.updateMany.length, 0);
  assert.equal(calls.events.length, 0);
});
