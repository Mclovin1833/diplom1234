import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import test from 'node:test';

import { createApp } from '../server/app.js';
import { loadSecurityConfig } from '../server/security/config.js';

const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const otherUserId = '2f6d62d6-3c0f-4e85-a17b-6f9e55c1b8d3';
const sessionId = '11111111-1111-4111-8111-111111111111';
const otherSessionId = '22222222-2222-4222-8222-222222222222';
const foreignSessionId = '33333333-3333-4333-8333-333333333333';
const firstCredentialId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const secondCredentialId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const revokedCredentialId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const foreignCredentialId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
const ceremonyId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';

const sessionToken = randomBytes(32).toString('base64url');
const csrfToken = randomBytes(32).toString('base64url');

const silentLogger = {
  log() {},
  error() {},
};

const sensitiveSentinels = [
  'public-key-sentinel',
  'credential-id-sentinel',
  'sign-counter-sentinel',
  'aaguid-sentinel',
];

function credentialRecord({
  id = firstCredentialId,
  recordUserId = userId,
  label = 'Work laptop',
  deviceType = 'MULTI_DEVICE',
  authenticatorAttachment = 'PLATFORM',
  createdAt = new Date('2026-11-01T10:00:00.000Z'),
  lastUsedAt = new Date('2026-12-02T18:30:00.000Z'),
  revokedAt = null,
} = {}) {
  return {
    id,
    userId: recordUserId,
    label,
    deviceType,
    authenticatorAttachment,
    createdAt,
    lastUsedAt,
    revokedAt,
    publicKey: Buffer.from('public-key-sentinel'),
    credentialId: Buffer.from('credential-id-sentinel'),
    signCounter: 'sign-counter-sentinel',
    aaguid: Buffer.from('aaguid-sentinel'),
    backupEligible: true,
    backupState: true,
    transports: ['INTERNAL'],
  };
}

function matchesCredentialWhere(record, where) {
  if (where.id !== undefined && record.id !== where.id) {
    return false;
  }

  if (where.userId !== undefined && record.userId !== where.userId) {
    return false;
  }

  if (where.revokedAt === null && record.revokedAt !== null) {
    return false;
  }

  return true;
}

function createPrisma({
  credentials = [
    credentialRecord(),
    credentialRecord({
      id: secondCredentialId,
      label: 'Phone',
      deviceType: 'SINGLE_DEVICE',
      authenticatorAttachment: 'CROSS_PLATFORM',
    }),
  ],
  challenge = null,
  passkey = null,
  userLockSucceeds = true,
} = {}) {
  const records = credentials.map((record) => structuredClone(record));
  const farFuture = new Date('2030-01-01T00:00:00.000Z');
  const sessionRecords = [
    {
      id: sessionId,
      userId,
      authMethod: 'PASSKEY',
      revokedAt: null,
      expiresAt: farFuture,
      idleExpiresAt: farFuture,
    },
    {
      id: otherSessionId,
      userId,
      authMethod: 'PASSWORD',
      revokedAt: null,
      expiresAt: farFuture,
      idleExpiresAt: farFuture,
    },
    {
      id: foreignSessionId,
      userId: otherUserId,
      authMethod: 'PASSKEY',
      revokedAt: null,
      expiresAt: farFuture,
      idleExpiresAt: farFuture,
    },
  ];
  const calls = {
    findMany: [],
    findFirst: [],
    updateMany: [],
    count: [],
    events: [],
    raw: [],
    sessionFindMany: [],
    sessionUpdateMany: [],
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
          createdAt: new Date('2026-12-03T10:00:00.000Z'),
          lastSeenAt: new Date('2026-12-03T10:10:00.000Z'),
          idleExpiresAt: farFuture,
          expiresAt: farFuture,
          user: {
            id: userId,
            email: 'researcher@example.com',
            displayName: 'Researcher',
            status: 'ACTIVE',
          },
        };
      },
      async findMany(args) {
        calls.sessionFindMany.push(args);

        return sessionRecords
          .filter((session) =>
            args.where.userId === undefined ||
            session.userId === args.where.userId)
          .filter((session) =>
            args.where.id?.not === undefined ||
            session.id !== args.where.id.not)
          .filter((session) =>
            args.where.revokedAt !== null ||
            session.revokedAt === null)
          .filter((session) =>
            args.where.expiresAt?.gt === undefined ||
            session.expiresAt > args.where.expiresAt.gt)
          .filter((session) =>
            args.where.idleExpiresAt?.gt === undefined ||
            session.idleExpiresAt > args.where.idleExpiresAt.gt)
          .map((session) => ({
            id: session.id,
            authMethod: session.authMethod,
          }));
      },
      async updateMany(args) {
        calls.sessionUpdateMany.push(args);
        let count = 0;

        for (const session of sessionRecords) {
          if (
            args.where.id !== undefined &&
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

          session.revokedAt = args.data.revokedAt;
          session.revocationReason = args.data.revocationReason;
          count += 1;
        }

        return { count };
      },
    },
    passkeyCredential: {
      async findMany(args) {
        calls.findMany.push(args);
        return records
          .filter((record) => matchesCredentialWhere(record, args.where))
          .map((record) => structuredClone(record));
      },
      async findFirst(args) {
        calls.findFirst.push(args);
        const record = records.find((item) => matchesCredentialWhere(item, args.where));
        return record === undefined ? null : structuredClone(record);
      },
      async updateMany(args) {
        calls.updateMany.push(args);
        let count = 0;

        for (const record of records) {
          if (!matchesCredentialWhere(record, args.where)) {
            continue;
          }

          if (Object.hasOwn(args.data, 'label')) {
            record.label = args.data.label;
          }

          if (Object.hasOwn(args.data, 'revokedAt')) {
            record.revokedAt = args.data.revokedAt;
          }

          count += 1;
        }

        return { count };
      },
      async count(args) {
        calls.count.push(args);
        return records.filter((record) => matchesCredentialWhere(record, args.where)).length;
      },
      async findUnique() {
        return passkey === null ? null : structuredClone(passkey);
      },
    },
    passkeyAuthenticationChallenge: {
      async findUnique() {
        return challenge === null ? null : structuredClone(challenge);
      },
    },
    securityEvent: {
      async create(args) {
        calls.events.push(args.data);
        return { id: `event-${calls.events.length}`, ...args.data };
      },
    },
    async $queryRaw(strings, ...values) {
      const sql = strings.join('?');
      calls.raw.push({ sql, values });

      if (sql.includes('FROM "users"') && sql.includes('FOR UPDATE')) {
        return userLockSucceeds ? [{ id: userId }] : [];
      }

      if (sql.includes('UPDATE "sessions"')) {
        return [{ id: sessionId }];
      }

      if (sql.includes('UPDATE "passkey_authentication_challenges"')) {
        return [{ id: ceremonyId }];
      }

      throw new Error(`Unsupported raw query: ${sql}`);
    },
    async $transaction(callback) {
      return callback(prisma);
    },
  };

  return { calls, prisma, records, sessionRecords };
}

async function startApp(t, prisma, { webauthn } = {}) {
  const config = loadSecurityConfig({ NODE_ENV: 'test' });
  const app = createApp(config, { logger: silentLogger, prisma, webauthn });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');

  t.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  });

  return `http://127.0.0.1:${server.address().port}`;
}

function authHeaders({ withCsrf = true } = {}) {
  const headers = {
    Cookie: withCsrf
      ? `passkey_session=${sessionToken}; passkey_session_csrf=${csrfToken}`
      : `passkey_session=${sessionToken}`,
    'X-Request-Id': 'credential_test_123',
  };

  if (withCsrf) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  return headers;
}

function sendJson(baseUrl, path, { method, body, headers = authHeaders() }) {
  return fetch(`${baseUrl}${path}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

test('listing returns only the user credentials with a safe projection', async (t) => {
  const { calls, prisma } = createPrisma({
    credentials: [
      credentialRecord(),
      credentialRecord({
        id: revokedCredentialId,
        label: null,
        revokedAt: new Date('2026-11-20T09:00:00.000Z'),
        lastUsedAt: null,
      }),
      credentialRecord({
        id: foreignCredentialId,
        recordUserId: otherUserId,
        label: 'Foreign passkey',
      }),
    ],
  });
  const baseUrl = await startApp(t, prisma);

  const response = await fetch(`${baseUrl}/api/credentials`, {
    headers: authHeaders(),
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.credentials.length, 2);
  assert.deepEqual(
    body.credentials.map((credential) => credential.id).sort(),
    [firstCredentialId, revokedCredentialId].sort(),
  );

  assert.deepEqual(
    Object.keys(body.credentials[0]).sort(),
    [
      'attachment',
      'createdAt',
      'deviceType',
      'id',
      'lastUsedAt',
      'name',
      'revokedAt',
      'status',
    ],
  );

  const serialized = JSON.stringify(body);
  for (const sentinel of sensitiveSentinels) {
    assert.equal(serialized.includes(sentinel), false);
  }

  const revoked = body.credentials.find((credential) => credential.id === revokedCredentialId);
  assert.equal(revoked.status, 'REVOKED');
  assert.equal(revoked.name, 'Passkey');
  assert.equal(revoked.lastUsedAt, null);

  assert.deepEqual(calls.findMany[0].where, { userId });
});

test('credential endpoints require an authenticated session', async (t) => {
  const { prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  for (const [method, path] of [
    ['GET', '/api/credentials'],
    ['PATCH', `/api/credentials/${firstCredentialId}`],
    ['DELETE', `/api/credentials/${firstCredentialId}`],
  ]) {
    const response = await fetch(`${baseUrl}${path}`, { method });
    assert.equal(response.status, 401, `${method} ${path}`);
  }
});

test('renaming an owned credential updates the label and returns safe data', async (t) => {
  const { calls, prisma, records } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const response = await sendJson(
    baseUrl,
    `/api/credentials/${firstCredentialId}`,
    { method: 'PATCH', body: { name: '  Home laptop  ' } },
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.credential.name, 'Home laptop');
  assert.equal(body.credential.id, firstCredentialId);
  assert.equal(records[0].label, 'Home laptop');
  assert.equal(JSON.stringify(body).includes('public-key-sentinel'), false);
  assert.equal(calls.events.length, 0);
});

test('renaming a foreign or unknown credential is reported as not found', async (t) => {
  const { calls, prisma, records } = createPrisma({
    credentials: [
      credentialRecord(),
      credentialRecord({
        id: foreignCredentialId,
        recordUserId: otherUserId,
        label: 'Foreign passkey',
      }),
    ],
  });
  const baseUrl = await startApp(t, prisma);

  for (const credentialId of [foreignCredentialId, ceremonyId]) {
    const response = await sendJson(
      baseUrl,
      `/api/credentials/${credentialId}`,
      { method: 'PATCH', body: { name: 'Attempted rename' } },
    );
    const body = await response.json();

    assert.equal(response.status, 404);
    assert.equal(body.error.code, 'NOT_FOUND');
  }

  assert.equal(records[0].label, 'Work laptop');
  assert.equal(records[1].label, 'Foreign passkey');
  assert.equal(calls.events.length, 0);
});

test('renaming rejects malformed ids and invalid names before updating', async (t) => {
  const { calls, prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const invalidNames = ['', '   ', 'bad\u0000name', 'x'.repeat(101)];

  for (const name of invalidNames) {
    const response = await sendJson(
      baseUrl,
      `/api/credentials/${firstCredentialId}`,
      { method: 'PATCH', body: { name } },
    );
    assert.equal(response.status, 400);
  }

  const extraProperty = await sendJson(
    baseUrl,
    `/api/credentials/${firstCredentialId}`,
    { method: 'PATCH', body: { name: 'Valid', extra: true } },
  );
  assert.equal(extraProperty.status, 400);

  const malformedId = await sendJson(
    baseUrl,
    '/api/credentials/not-a-uuid',
    { method: 'PATCH', body: { name: 'Valid' } },
  );
  assert.equal(malformedId.status, 400);

  assert.equal(calls.updateMany.length, 0);
});

test('revoking an owned credential records audit events and revokes other sessions', async (t) => {
  const { calls, prisma, records, sessionRecords } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const response = await sendJson(
    baseUrl,
    `/api/credentials/${firstCredentialId}`,
    { method: 'DELETE' },
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.deepEqual(body, {
    status: 'revoked',
    credentialId: firstCredentialId,
  });

  assert.ok(records[0].revokedAt instanceof Date);
  assert.equal(records[1].revokedAt, null);

  const ownSessions = sessionRecords.filter(
    (session) => session.userId === userId,
  );
  assert.equal(ownSessions[0].id, sessionId);
  assert.equal(ownSessions[0].revokedAt, null);
  assert.ok(ownSessions[1].revokedAt instanceof Date);
  assert.equal(ownSessions[1].revocationReason, 'CREDENTIAL_CHANGED');

  const foreignSession = sessionRecords.find(
    (session) => session.id === foreignSessionId,
  );
  assert.equal(foreignSession.revokedAt, null);

  assert.deepEqual(calls.events, [
    {
      userId,
      sessionId: otherSessionId,
      eventType: 'SESSION_REVOKED',
      authMethod: 'PASSWORD',
      outcome: 'SUCCESS',
      reasonCode: 'PASSKEY_REVOKED',
    },
    {
      userId,
      sessionId,
      eventType: 'PASSKEY_REVOKED',
      authMethod: 'PASSKEY',
      outcome: 'SUCCESS',
      reasonCode: 'USER_REVOKED_PASSKEY',
    },
  ]);
});

test('revoking the last active credential is blocked safely', async (t) => {
  const { calls, prisma, records } = createPrisma({
    credentials: [credentialRecord()],
  });
  const baseUrl = await startApp(t, prisma);

  const response = await sendJson(
    baseUrl,
    `/api/credentials/${firstCredentialId}`,
    { method: 'DELETE' },
  );
  const body = await response.json();

  assert.equal(response.status, 409);
  assert.equal(body.error.code, 'LAST_CREDENTIAL');
  assert.equal(records[0].revokedAt, null);
  assert.equal(calls.updateMany.length, 0);
  assert.equal(calls.events.length, 0);
});

test('revoking foreign, unknown, or already revoked credentials is not found', async (t) => {
  const { calls, prisma, records } = createPrisma({
    credentials: [
      credentialRecord(),
      credentialRecord({
        id: revokedCredentialId,
        revokedAt: new Date('2026-11-20T09:00:00.000Z'),
      }),
      credentialRecord({
        id: foreignCredentialId,
        recordUserId: otherUserId,
      }),
    ],
  });
  const baseUrl = await startApp(t, prisma);

  for (const credentialId of [foreignCredentialId, revokedCredentialId, ceremonyId]) {
    const response = await sendJson(
      baseUrl,
      `/api/credentials/${credentialId}`,
      { method: 'DELETE' },
    );
    assert.equal(response.status, 404);
  }

  assert.equal(records[0].revokedAt, null);
  assert.equal(records[2].revokedAt, null);
  assert.equal(calls.events.length, 0);
});

test('credential mutations require a matching CSRF token', async (t) => {
  const { calls, prisma } = createPrisma();
  const baseUrl = await startApp(t, prisma);

  const rename = await sendJson(
    baseUrl,
    `/api/credentials/${firstCredentialId}`,
    {
      method: 'PATCH',
      body: { name: 'No token' },
      headers: authHeaders({ withCsrf: false }),
    },
  );
  assert.equal(rename.status, 403);
  assert.equal((await rename.json()).error.code, 'CSRF_REJECTED');

  const revoke = await sendJson(
    baseUrl,
    `/api/credentials/${firstCredentialId}`,
    {
      method: 'DELETE',
      headers: authHeaders({ withCsrf: false }),
    },
  );
  assert.equal(revoke.status, 403);

  assert.equal(calls.updateMany.length, 0);
});

function authenticationResponse() {
  const rawId = Buffer.alloc(16, 7).toString('base64url');

  return {
    id: rawId,
    rawId,
    type: 'public-key',
    response: {
      clientDataJSON: Buffer.from('client-data').toString('base64url'),
      authenticatorData: Buffer.from('authenticator-data').toString('base64url'),
      signature: Buffer.from('signature').toString('base64url'),
    },
  };
}

function authenticationChallenge() {
  return {
    id: ceremonyId,
    challenge: Buffer.alloc(32, 3),
    expiresAt: new Date(Date.now() + 60_000),
    consumedAt: null,
  };
}

function eligiblePasskey({ revokedAt = null, signCounter = 5n } = {}) {
  return {
    id: firstCredentialId,
    userId,
    credentialId: Buffer.alloc(16, 7),
    publicKey: Buffer.alloc(32, 4),
    signCounter,
    backupEligible: false,
    backupState: false,
    deviceType: 'SINGLE_DEVICE',
    authenticatorAttachment: 'PLATFORM',
    transports: ['INTERNAL'],
    aaguid: null,
    label: 'Test passkey',
    createdAt: new Date('2026-11-01T10:00:00.000Z'),
    lastUsedAt: null,
    revokedAt,
    user: {
      id: userId,
      email: 'researcher@example.com',
      displayName: 'Researcher',
      status: 'ACTIVE',
      deletedAt: null,
    },
  };
}

test('revoked credentials cannot authenticate and record a failure', async (t) => {
  const { calls, prisma } = createPrisma({
    challenge: authenticationChallenge(),
    passkey: eligiblePasskey({ revokedAt: new Date('2026-12-01T00:00:00.000Z') }),
  });
  const baseUrl = await startApp(t, prisma, {
    webauthn: {
      async generateAuthenticationOptions() {
        throw new Error('Not used');
      },
      async verifyAuthenticationResponse() {
        throw new Error('Must not verify a revoked credential');
      },
    },
  });

  const response = await sendJson(
    baseUrl,
    '/api/auth/passkey/login/verify',
    {
      method: 'POST',
      body: {
        ceremonyId,
        response: authenticationResponse(),
      },
      headers: { 'X-Request-Id': 'credential_test_123' },
    },
  );

  assert.equal(response.status, 401);
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal(calls.events.length, 1);
  assert.equal(calls.events[0].eventType, 'PASSKEY_AUTHENTICATION_FAILED');
  assert.equal(calls.events[0].reasonCode, 'CREDENTIAL_NOT_ELIGIBLE');
});

test('counter regression is rejected with a counter anomaly event', async (t) => {
  const { calls, prisma, records } = createPrisma({
    challenge: authenticationChallenge(),
    passkey: eligiblePasskey({ signCounter: 5n }),
  });
  const baseUrl = await startApp(t, prisma, {
    webauthn: {
      async generateAuthenticationOptions() {
        throw new Error('Not used');
      },
      async verifyAuthenticationResponse() {
        return {
          verified: true,
          authenticationInfo: {
            userVerified: true,
            credentialID: Buffer.alloc(16, 7).toString('base64url'),
            newCounter: 5,
            credentialDeviceType: 'singleDevice',
            credentialBackedUp: false,
          },
        };
      },
    },
  });

  const response = await sendJson(
    baseUrl,
    '/api/auth/passkey/login/verify',
    {
      method: 'POST',
      body: {
        ceremonyId,
        response: authenticationResponse(),
      },
      headers: { 'X-Request-Id': 'credential_test_123' },
    },
  );

  assert.equal(response.status, 401);
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal(records[0].revokedAt, null);

  const anomaly = calls.events.find(
    (event) => event.eventType === 'PASSKEY_COUNTER_ANOMALY',
  );
  assert.deepEqual(anomaly, {
    userId,
    eventType: 'PASSKEY_COUNTER_ANOMALY',
    authMethod: 'PASSKEY',
    outcome: 'DENIED',
    reasonCode: 'COUNTER_REGRESSION',
  });
  assert.ok(
    calls.events.some(
      (event) =>
        event.eventType === 'PASSKEY_AUTHENTICATION_FAILED' &&
        event.reasonCode === 'COUNTER_REGRESSION',
    ),
  );
});
