import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import test from 'node:test';

import argon2 from 'argon2';

import { createApp } from '../server/app.js';
import { loadSecurityConfig } from '../server/security/config.js';

const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const currentSessionId = '11111111-1111-4111-8111-111111111111';
const otherSessionId = '22222222-2222-4222-8222-222222222222';
const secondSessionId = '33333333-3333-4333-8333-333333333333';
const revokedSessionId = '44444444-4444-4444-8444-444444444444';

const email = 'researcher@example.com';
const password = 'correct horse battery staple';
const newPassword = 'a new correct horse battery staple';

const sessionToken = randomBytes(32).toString('base64url');
const csrfToken = randomBytes(32).toString('base64url');

const argon2Options = {
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
};

const silentLogger = {
  log() {},
  error() {},
};

function futureDate(minutes = 30) {
  return new Date(Date.now() + minutes * 60 * 1000);
}

function userRecord({
  recordEmail = email,
  passwordHash = null,
  status = 'ACTIVE',
  deletedAt = null,
} = {}) {
  return {
    id: userId,
    email: recordEmail,
    displayName: null,
    passwordHash,
    status,
    deletedAt,
    createdAt: new Date('2026-12-03T10:00:00.000Z'),
    updatedAt: new Date('2026-12-03T10:00:00.000Z'),
  };
}

function sessionRecord({
  id = currentSessionId,
  authMethod = 'PASSWORD',
  revokedAt = null,
} = {}) {
  return {
    id,
    userId,
    tokenHash: Buffer.alloc(32, 1),
    authMethod,
    createdAt: new Date('2026-12-03T10:00:00.000Z'),
    lastSeenAt: new Date('2026-12-03T10:10:00.000Z'),
    idleExpiresAt: futureDate(30),
    expiresAt: futureDate(480),
    revokedAt,
    revocationReason: null,
  };
}

function createPrisma({ users = [], sessions = [] } = {}) {
  const state = {
    users: structuredClone(users),
    sessions: structuredClone(sessions),
    events: [],
  };

  const calls = {
    userFindUnique: [],
    userCreate: [],
    userUpdateMany: [],
    sessionCreate: [],
    sessionFindMany: [],
    sessionUpdateMany: [],
  };

  function userForSession(session) {
    const user = state.users.find((item) => item.id === session.userId);

    return user === undefined
      ? null
      : {
          id: user.id,
          email: user.email,
          displayName: user.displayName,
          status: user.status,
        };
  }

  const prisma = {
    user: {
      async findUnique(args) {
        calls.userFindUnique.push(args);

        const user =
          args.where.id !== undefined
            ? state.users.find((item) => item.id === args.where.id)
            : state.users.find((item) => item.email === args.where.email);

        return user === undefined ? null : { ...user };
      },
      async create(args) {
        calls.userCreate.push(args);

        if (
          state.users.some((item) => item.email === args.data.email)
        ) {
          const error = new Error('Unique constraint failed');
          error.code = 'P2002';
          error.meta = { target: ['email'] };
          throw error;
        }

        const user = {
          id: randomUUID(),
          displayName: null,
          status: 'ACTIVE',
          deletedAt: null,
          createdAt: new Date(),
          updatedAt: new Date(),
          ...args.data,
        };

        state.users.push(user);

        return { ...user };
      },
      async updateMany(args) {
        calls.userUpdateMany.push(args);

        let count = 0;

        for (const user of state.users) {
          if (args.where.id !== undefined && user.id !== args.where.id) {
            continue;
          }

          if (
            args.where.passwordHash !== undefined &&
            user.passwordHash !== args.where.passwordHash
          ) {
            continue;
          }

          if (
            args.where.status !== undefined &&
            user.status !== args.where.status
          ) {
            continue;
          }

          if (
            args.where.deletedAt === null &&
            user.deletedAt !== null
          ) {
            continue;
          }

          Object.assign(user, args.data);
          count += 1;
        }

        return { count };
      },
    },
    session: {
      async findFirst() {
        const current = state.sessions[0];

        return current !== undefined && current.revokedAt === null
          ? { id: current.id }
          : null;
      },
      async findUnique(args) {
        const session = state.sessions.find(
          (item) => item.id === args.where.id,
        );

        return session === undefined
          ? null
          : { ...session, user: userForSession(session) };
      },
      async create(args) {
        calls.sessionCreate.push(args);

        const now = new Date();
        const session = {
          id: randomUUID(),
          createdAt: now,
          lastSeenAt: now,
          idleExpiresAt: futureDate(30),
          expiresAt: futureDate(480),
          revokedAt: null,
          revocationReason: null,
          ...args.data,
        };

        state.sessions.push(session);

        return { ...session };
      },
      async findMany(args) {
        calls.sessionFindMany.push(args);

        return state.sessions
          .filter((session) => {
            if (
              args.where.userId !== undefined &&
              session.userId !== args.where.userId
            ) {
              return false;
            }

            if (
              args.where.id?.not !== undefined &&
              session.id === args.where.id.not
            ) {
              return false;
            }

            if (
              args.where.revokedAt === null &&
              session.revokedAt !== null
            ) {
              return false;
            }

            if (
              args.where.expiresAt?.gt instanceof Date &&
              !(
                session.expiresAt instanceof Date &&
                session.expiresAt.getTime() >
                  args.where.expiresAt.gt.getTime()
              )
            ) {
              return false;
            }

            if (
              args.where.idleExpiresAt?.gt instanceof Date &&
              !(
                session.idleExpiresAt instanceof Date &&
                session.idleExpiresAt.getTime() >
                  args.where.idleExpiresAt.gt.getTime()
              )
            ) {
              return false;
            }

            return true;
          })
          .map((session) => ({
            id: session.id,
            authMethod: session.authMethod,
          }));
      },
      async updateMany(args) {
        calls.sessionUpdateMany.push(args);

        let count = 0;

        for (const session of state.sessions) {
          if (
            args.where.id !== undefined &&
            typeof args.where.id === 'string' &&
            session.id !== args.where.id
          ) {
            continue;
          }

          if (
            args.where.userId !== undefined &&
            session.userId !== args.where.userId
          ) {
            continue;
          }

          if (
            args.where.revokedAt === null &&
            session.revokedAt !== null
          ) {
            continue;
          }

          Object.assign(session, args.data);
          count += 1;
        }

        return { count };
      },
    },
    securityEvent: {
      async create(args) {
        const event = {
          id: randomUUID(),
          createdAt: new Date(),
          ...args.data,
        };

        state.events.push(event);

        return event;
      },
    },
    async $queryRaw(strings) {
      const sql = strings.join(' ');

      if (sql.includes('UPDATE "sessions"')) {
        return state.sessions[0] === undefined
          ? []
          : [{ id: state.sessions[0].id }];
      }

      if (sql.includes('FROM "users"')) {
        return state.users.some(
          (user) =>
            user.id === userId &&
            user.status === 'ACTIVE' &&
            user.deletedAt === null,
        )
          ? [{ id: userId }]
          : [];
      }

      return [];
    },
    async $transaction(callback) {
      return callback(prisma);
    },
  };

  return { calls, prisma, state };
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

function postJson(baseUrl, path, body, headers = {}) {
  return fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

function authenticatedHeaders() {
  return {
    Cookie: `passkey_session=${sessionToken}; passkey_session_csrf=${csrfToken}`,
    'X-CSRF-Token': csrfToken,
    'X-Request-Id': 'password_test',
  };
}

function eventsOfType(state, eventType) {
  return state.events.filter((event) => event.eventType === eventType);
}

test('password registration stores an Argon2id hash and records the event', async (t) => {
  const { prisma, state } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const response = await postJson(baseUrl, '/api/auth/password/register', {
    email: 'New.User@Example.com',
    password,
  });
  const body = await response.json();

  assert.equal(response.status, 202);
  assert.deepEqual(body, {
    status: 'accepted',
    message:
      'Registration request accepted. If this email can be used, the account is ready to sign in.',
  });
  assert.equal(JSON.stringify(body).includes('new.user@example.com'), false);
  assert.equal('password' in body, false);
  assert.equal('passwordHash' in body, false);

  const stored = state.users[0];
  assert.equal(stored.email, 'new.user@example.com');
  assert.match(stored.passwordHash, /^\$argon2id\$/);
  assert.notEqual(stored.passwordHash, password);
  assert.equal(await argon2.verify(stored.passwordHash, password), true);

  assert.equal(state.events.length, 1);
  assert.equal(state.events[0].eventType, 'USER_REGISTERED');
  assert.equal(state.events[0].outcome, 'SUCCESS');
  assert.equal(state.events[0].userId, stored.id);
  assert.equal(JSON.stringify(state.events).includes(password), false);
});

test('password registration rejects invalid email and weak passwords', async (t) => {
  const { prisma, state } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const invalidEmail = await postJson(baseUrl, '/api/auth/password/register', {
    email: 'not-an-email',
    password,
  });
  assert.equal(invalidEmail.status, 400);
  assert.equal((await invalidEmail.json()).error.code, 'VALIDATION_ERROR');

  const weakPassword = await postJson(baseUrl, '/api/auth/password/register', {
    email,
    password: 'short',
  });
  assert.equal(weakPassword.status, 400);
  assert.equal((await weakPassword.json()).error.code, 'WEAK_PASSWORD');

  assert.equal(state.users.length, 0);
  assert.equal(state.events.length, 0);
});

test('password registration does not reveal a duplicate email', async (t) => {
  const originalHash = await argon2.hash(password, argon2Options);
  const { prisma, state } = createPrisma({
    users: [userRecord({ passwordHash: originalHash })],
  });
  const baseUrl = await startApp(t, prisma);

  const response = await postJson(baseUrl, '/api/auth/password/register', {
    email,
    password: 'another correct horse battery staple',
  });
  const body = await response.json();

  assert.equal(response.status, 202);
  assert.deepEqual(body, {
    status: 'accepted',
    message:
      'Registration request accepted. If this email can be used, the account is ready to sign in.',
  });
  assert.equal(state.users.length, 1);
  assert.equal(state.users[0].passwordHash, originalHash);
});

test('password login creates a PASSWORD session and sets both cookies', async (t) => {
  const passwordHash = await argon2.hash(password, argon2Options);
  const { prisma, state } = createPrisma({
    users: [userRecord({ passwordHash })],
    sessions: [],
  });
  const baseUrl = await startApp(t, prisma);

  const response = await postJson(baseUrl, '/api/auth/password/login', {
    email: 'Researcher@Example.com',
    password,
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.status, 'authenticated');
  assert.equal(body.authMethod, 'PASSWORD');
  assert.equal(body.user.email, email);
  assert.equal('passwordHash' in body.user, false);

  const cookies = response.headers.getSetCookie();
  assert.equal(cookies.length, 2);
  assert.match(cookies[0], /^passkey_session=/);
  assert.match(cookies[0], /HttpOnly/);
  assert.match(cookies[1], /^passkey_session_csrf=/);

  const session = state.sessions[0];
  assert.equal(session.userId, userId);
  assert.equal(session.authMethod, 'PASSWORD');

  assert.deepEqual(
    eventsOfType(state, 'LOGIN_SUCCEEDED').map((event) => ({
      userId: event.userId,
      authMethod: event.authMethod,
      outcome: event.outcome,
    })),
    [{ userId, authMethod: 'PASSWORD', outcome: 'SUCCESS' }],
  );
  assert.equal(JSON.stringify(state.events).includes(password), false);
});

test('wrong password, unknown email, inactive account, and passkey-only accounts return the same generic error', async (t) => {
  const passwordHash = await argon2.hash(password, argon2Options);
  const cases = [
    {
      name: 'wrong password',
      record: userRecord({ passwordHash }),
      attempt: 'wrong password value',
    },
    { name: 'unknown email', record: null, attempt: password },
    {
      name: 'inactive',
      record: userRecord({ passwordHash, status: 'DISABLED' }),
      attempt: password,
    },
    {
      name: 'passkey only',
      record: userRecord({ passwordHash: null }),
      attempt: password,
    },
  ];

  const messages = [];

  for (const testCase of cases) {
    const { prisma, state } = createPrisma({
      users: testCase.record === null ? [] : [testCase.record],
      sessions: [],
    });
    const baseUrl = await startApp(t, prisma);

    const response = await postJson(baseUrl, '/api/auth/password/login', {
      email,
      password: testCase.attempt,
    });
    const body = await response.json();

    assert.equal(response.status, 401, testCase.name);
    assert.equal(body.error.code, 'INVALID_CREDENTIALS', testCase.name);
    assert.equal(response.headers.getSetCookie().length, 0, testCase.name);
    assert.equal(state.sessions.length, 0, testCase.name);

    const failed = eventsOfType(state, 'LOGIN_FAILED');
    assert.equal(failed.length, 1, testCase.name);
    assert.equal(failed[0].outcome, 'FAILURE', testCase.name);
    assert.equal(failed[0].authMethod, 'PASSWORD', testCase.name);

    messages.push(body.error.message);
  }

  assert.equal(new Set(messages).size, 1);
});

test('repeated failed logins are rate limited without touching the database', async (t) => {
  const passwordHash = await argon2.hash(password, argon2Options);
  const { calls, prisma, state } = createPrisma({
    users: [userRecord({ passwordHash })],
    sessions: [],
  });
  const baseUrl = await startApp(t, prisma);

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const response = await postJson(baseUrl, '/api/auth/password/login', {
      email,
      password: 'wrong password value',
    });
    assert.equal(response.status, 401);
  }

  const blocked = await postJson(baseUrl, '/api/auth/password/login', {
    email,
    password: 'wrong password value',
  });
  const body = await blocked.json();

  assert.equal(blocked.status, 429);
  assert.equal(body.error.code, 'AUTH_RATE_LIMITED');
  assert.match(blocked.headers.get('retry-after'), /^\d+$/);
  assert.equal(calls.userFindUnique.length, 5);
  assert.equal(eventsOfType(state, 'AUTH_RATE_LIMITED').length, 1);
  assert.equal(state.events.length, 6);
});

test('successful sign-in resets the credential failure limiter', async (t) => {
  const passwordHash = await argon2.hash(password, argon2Options);
  const { prisma } = createPrisma({
    users: [userRecord({ passwordHash })],
    sessions: [],
  });
  const baseUrl = await startApp(t, prisma);

  for (let attempt = 0; attempt < 4; attempt += 1) {
    const response = await postJson(baseUrl, '/api/auth/password/login', {
      email,
      password: 'wrong password value',
    });
    assert.equal(response.status, 401);
    await response.json();
  }

  const success = await postJson(baseUrl, '/api/auth/password/login', {
    email,
    password,
  });
  assert.equal(success.status, 200);
  await success.json();

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const response = await postJson(baseUrl, '/api/auth/password/login', {
      email,
      password: 'wrong password value',
    });
    assert.equal(response.status, 401);
    await response.json();
  }
});

async function changeFixture({ passwordHash, currentAuthMethod = 'PASSWORD' } = {}) {
  const { prisma, state, calls } = createPrisma({
    users: [userRecord({ passwordHash })],
    sessions: [
      sessionRecord({ authMethod: currentAuthMethod }),
      sessionRecord({ id: otherSessionId }),
      sessionRecord({ id: secondSessionId, authMethod: 'PASSKEY' }),
      sessionRecord({ id: revokedSessionId, revokedAt: new Date('2026-12-03T10:00:00.000Z') }),
    ],
  });

  return { prisma, state, calls };
}

test('password change rehashes the password, records the event, and revokes other sessions', async (t) => {
  const passwordHash = await argon2.hash(password, argon2Options);
  const { prisma, state } = await changeFixture({ passwordHash });
  const baseUrl = await startApp(t, prisma);

  const response = await postJson(
    baseUrl,
    '/api/auth/password/change',
    { currentPassword: password, newPassword },
    authenticatedHeaders(),
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.deepEqual(body, {
    status: 'password-changed',
    revokedSessions: 2,
  });

  const user = state.users.find((item) => item.id === userId);
  assert.match(user.passwordHash, /^\$argon2id\$/);
  assert.equal(await argon2.verify(user.passwordHash, newPassword), true);
  assert.equal(await argon2.verify(user.passwordHash, password), false);

  const current = state.sessions.find((item) => item.id === currentSessionId);
  assert.equal(current.revokedAt, null);

  for (const id of [otherSessionId, secondSessionId]) {
    const session = state.sessions.find((item) => item.id === id);
    assert.ok(session.revokedAt instanceof Date);
    assert.equal(session.revocationReason, 'CREDENTIAL_CHANGED');
  }

  assert.equal(
    state.sessions.find((item) => item.id === revokedSessionId).revocationReason,
    null,
  );

  const changed = eventsOfType(state, 'PASSWORD_CHANGED');
  assert.equal(changed.length, 1);
  assert.equal(changed[0].outcome, 'SUCCESS');
  assert.equal(changed[0].sessionId, currentSessionId);
  assert.equal(changed[0].reasonCode, 'USER_CHANGED_PASSWORD');

  const revoked = eventsOfType(state, 'SESSION_REVOKED');
  assert.deepEqual(
    revoked.map((event) => event.sessionId).sort(),
    [otherSessionId, secondSessionId].sort(),
  );
  assert.equal(JSON.stringify(state.events).includes(password), false);
  assert.equal(JSON.stringify(state.events).includes(newPassword), false);
});

test('password change rejects an incorrect current password without modifying it', async (t) => {
  const passwordHash = await argon2.hash(password, argon2Options);
  const { prisma, state } = await changeFixture({ passwordHash });
  const baseUrl = await startApp(t, prisma);

  const response = await postJson(
    baseUrl,
    '/api/auth/password/change',
    { currentPassword: 'wrong current password', newPassword },
    authenticatedHeaders(),
  );
  const body = await response.json();

  assert.equal(response.status, 400);
  assert.equal(body.error.code, 'INVALID_CURRENT_PASSWORD');
  assert.equal(state.users[0].passwordHash, passwordHash);
  assert.equal(state.sessions.filter((item) => item.revokedAt !== null).length, 1);

  const changed = eventsOfType(state, 'PASSWORD_CHANGED');
  assert.equal(changed.length, 1);
  assert.equal(changed[0].outcome, 'DENIED');
  assert.equal(changed[0].reasonCode, 'INVALID_CURRENT_PASSWORD');
  assert.equal(JSON.stringify(state.events).includes(password), false);
});

test('password change validates the new password and protects the mutation with CSRF', async (t) => {
  const passwordHash = await argon2.hash(password, argon2Options);
  const { prisma, state } = await changeFixture({ passwordHash });
  const baseUrl = await startApp(t, prisma);

  const weak = await postJson(
    baseUrl,
    '/api/auth/password/change',
    { currentPassword: password, newPassword: 'short' },
    authenticatedHeaders(),
  );
  assert.equal(weak.status, 400);
  assert.equal((await weak.json()).error.code, 'WEAK_PASSWORD');
  assert.equal(state.users[0].passwordHash, passwordHash);

  const noCsrf = await postJson(
    baseUrl,
    '/api/auth/password/change',
    { currentPassword: password, newPassword },
    {
      Cookie: `passkey_session=${sessionToken}`,
      'X-Request-Id': 'password_test',
    },
  );
  assert.equal(noCsrf.status, 403);
  assert.equal((await noCsrf.json()).error.code, 'CSRF_REJECTED');
  assert.equal(state.users[0].passwordHash, passwordHash);
});

test('password change refuses accounts that do not have a password', async (t) => {
  const { prisma, state } = await changeFixture({
    passwordHash: null,
    currentAuthMethod: 'PASSKEY',
  });
  const baseUrl = await startApp(t, prisma);

  const response = await postJson(
    baseUrl,
    '/api/auth/password/change',
    { currentPassword: password, newPassword },
    authenticatedHeaders(),
  );
  const body = await response.json();

  assert.equal(response.status, 409);
  assert.equal(body.error.code, 'PASSWORD_NOT_SET');
  assert.equal(state.users[0].passwordHash, null);

  const changed = eventsOfType(state, 'PASSWORD_CHANGED');
  assert.equal(changed.length, 1);
  assert.equal(changed[0].outcome, 'DENIED');
  assert.equal(changed[0].reasonCode, 'PASSWORD_NOT_SET');
});
