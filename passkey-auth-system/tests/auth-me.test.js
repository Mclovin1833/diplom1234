import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import { createApp } from '../server/app.js';
import { loadSecurityConfig } from '../server/security/config.js';

const validToken = 'A'.repeat(43);
const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const sessionRecord = {
  id: 'session-record-id',
  userId,
  authMethod: 'PASSKEY',
  createdAt: new Date('2026-12-03T10:00:00.000Z'),
  lastSeenAt: new Date('2026-12-03T10:01:00.000Z'),
  idleExpiresAt: new Date('2026-12-03T10:31:00.000Z'),
  expiresAt: new Date('2026-12-03T18:00:00.000Z'),
  user: {
    id: userId,
    email: 'researcher@example.com',
    displayName: 'Researcher',
    status: 'ACTIVE',
  },
};

const silentLogger = {
  log() {},
  error() {},
};

function createSessionPrisma({
  record = sessionRecord,
  lookupSucceeds = true,
  updateSucceeds = true,
  activePasskeyCount = 2,
  lastSignIn = { createdAt: new Date('2026-12-03T10:01:00.000Z') },
  hasPassword = true,
  summaryFails = false,
} = {}) {
  const calls = {
    findFirst: [],
    update: [],
    findUnique: [],
    passkeyCount: [],
    lastSignIn: [],
    passwordStatus: [],
  };

  const prisma = {
    session: {
      async findFirst(args) {
        calls.findFirst.push(args);
        return lookupSucceeds && record !== null ? { id: record.id } : null;
      },
      async findUnique(args) {
        calls.findUnique.push(args);
        return record;
      },
    },
    passkeyCredential: {
      async count(args) {
        calls.passkeyCount.push(args);

        if (summaryFails) {
          throw new Error('database unavailable');
        }

        return activePasskeyCount;
      },
    },
    securityEvent: {
      async findFirst(args) {
        calls.lastSignIn.push(args);

        if (summaryFails) {
          throw new Error('database unavailable');
        }

        return lastSignIn;
      },
    },
    user: {
      async findUnique(args) {
        calls.passwordStatus.push(args);

        if (summaryFails) {
          throw new Error('database unavailable');
        }

        return { passwordHash: hasPassword ? '$argon2id$stored-hash' : null };
      },
    },
    async $queryRaw(strings, ...values) {
      calls.update.push({ sql: strings.join('?'), values });
      return updateSucceeds && record !== null ? [{ id: record.id }] : [];
    },
  };

  return { calls, prisma };
}

async function startApp(t, prisma) {
  const app = createApp(
    loadSecurityConfig({ NODE_ENV: 'test' }),
    { logger: silentLogger, prisma },
  );
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');

  t.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  });

  return `http://127.0.0.1:${server.address().port}`;
}

function getMe(baseUrl, token) {
  return fetch(`${baseUrl}/api/auth/me`, {
    headers: token === undefined ? {} : { Cookie: `passkey_session=${token}` },
  });
}

test('valid session returns the ACTIVE status required by the frontend', async (t) => {
  const { calls, prisma } = createSessionPrisma();
  const baseUrl = await startApp(t, prisma);
  const response = await getMe(baseUrl, validToken);
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('set-cookie'), null);
  assert.deepEqual(body, {
    authenticated: true,
    user: {
      id: userId,
      email: 'researcher@example.com',
      displayName: 'Researcher',
      status: 'ACTIVE',
    },
    authMethod: 'PASSKEY',
    activePasskeyCount: 2,
    lastSignInAt: '2026-12-03T10:01:00.000Z',
    hasPassword: true,
  });
  assert.equal(calls.findFirst.length, 1);
  assert.equal(Buffer.isBuffer(calls.findFirst[0].where.tokenHash), true);
  assert.equal(calls.findFirst[0].where.tokenHash.length, 32);
  assert.equal(calls.update.length, 1);
  assert.equal(calls.findUnique.length, 1);

  assert.equal(calls.passkeyCount.length, 1);
  assert.deepEqual(calls.passkeyCount[0], {
    where: {
      userId,
      revokedAt: null,
    },
  });

  assert.equal(calls.lastSignIn.length, 1);
  assert.deepEqual(calls.lastSignIn[0], {
    where: {
      userId,
      eventType: 'LOGIN_SUCCEEDED',
      outcome: 'SUCCESS',
    },
    select: {
      createdAt: true,
    },
    orderBy: {
      createdAt: 'desc',
    },
  });

  assert.equal(calls.passwordStatus.length, 1);
  assert.deepEqual(calls.passwordStatus[0], {
    where: { id: userId },
    select: { passwordHash: true },
  });
});

test('passkey-only accounts report that no password is set', async (t) => {
  const { prisma } = createSessionPrisma({ hasPassword: false });
  const baseUrl = await startApp(t, prisma);
  const response = await getMe(baseUrl, validToken);
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.hasPassword, false);
});

test('account summary reports no recorded sign-in when no success event exists', async (t) => {
  const { prisma } = createSessionPrisma({ lastSignIn: null });
  const baseUrl = await startApp(t, prisma);
  const response = await getMe(baseUrl, validToken);
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.activePasskeyCount, 2);
  assert.equal(body.lastSignInAt, null);
});

test('account summary failure returns 503 without exposing session data', async (t) => {
  const { prisma } = createSessionPrisma({ summaryFails: true });
  const baseUrl = await startApp(t, prisma);
  const response = await getMe(baseUrl, validToken);
  const body = await response.json();

  assert.equal(response.status, 503);
  assert.equal(body.error.code, 'DATABASE_UNAVAILABLE');
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal('user' in body, false);
  assert.equal('authMethod' in body, false);
});

test('missing session cookie returns 401 without database access', async (t) => {
  const { calls, prisma } = createSessionPrisma();
  const baseUrl = await startApp(t, prisma);
  const response = await getMe(baseUrl);
  const body = await response.json();

  assert.equal(response.status, 401);
  assert.equal(body.error.code, 'UNAUTHORIZED');
  assert.equal(calls.findFirst.length, 0);
  assert.equal(calls.update.length, 0);
  assert.equal(calls.findUnique.length, 0);
});

test('malformed session token returns 401 without database access', async (t) => {
  const { calls, prisma } = createSessionPrisma();
  const baseUrl = await startApp(t, prisma);
  const response = await getMe(baseUrl, 'short');
  const body = await response.json();

  assert.equal(response.status, 401);
  assert.equal(body.error.code, 'UNAUTHORIZED');
  assert.equal(calls.findFirst.length, 0);
  assert.equal(calls.update.length, 0);
  assert.equal(calls.findUnique.length, 0);
});

test('revoked or disabled session returns 401 after lookup', async (t) => {
  const { calls, prisma } = createSessionPrisma({ lookupSucceeds: false });
  const baseUrl = await startApp(t, prisma);
  const response = await getMe(baseUrl, validToken);
  const body = await response.json();

  assert.equal(response.status, 401);
  assert.equal(body.error.code, 'UNAUTHORIZED');
  assert.equal(calls.findFirst.length, 1);
  assert.equal(calls.update.length, 0);
  assert.equal(calls.findUnique.length, 0);
});

test('session expiring during validation returns 401', async (t) => {
  const { calls, prisma } = createSessionPrisma({ updateSucceeds: false });
  const baseUrl = await startApp(t, prisma);
  const response = await getMe(baseUrl, validToken);
  const body = await response.json();

  assert.equal(response.status, 401);
  assert.equal(body.error.code, 'UNAUTHORIZED');
  assert.equal(calls.findFirst.length, 1);
  assert.equal(calls.update.length, 1);
  assert.equal(calls.findUnique.length, 0);
});
