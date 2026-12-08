import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import { createApp } from '../server/app.js';
import { loadSecurityConfig } from '../server/security/config.js';

const requestId = 'registration_123';
const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const createdAt = new Date('2026-11-29T12:34:56.000Z');

function createCaptureLogger() {
  const entries = { log: [], error: [] };

  return {
    entries,
    logger: {
      log(value) {
        entries.log.push(JSON.parse(value));
      },
      error(value) {
        entries.error.push(JSON.parse(value));
      },
    },
  };
}

function createPrismaMock(createUser = (args) => ({
  id: userId,
  email: args.data.email,
  status: 'ACTIVE',
  createdAt,
  updatedAt: createdAt,
  deletedAt: null,
  passwordHash: 'internal-password-hash-sentinel',
})) {
  const calls = {
    userCreate: [],
    securityEventCreate: [],
    sessionCreate: 0,
    passkeyCreate: 0,
    totpCreate: 0,
  };

  const prisma = {
    user: {
      async create(args) {
        calls.userCreate.push(args);
        return createUser(args);
      },
    },
    securityEvent: {
      async create(args) {
        calls.securityEventCreate.push(args);
      },
    },
    session: {
      async create() {
        calls.sessionCreate += 1;
        throw new Error('Unexpected session creation');
      },
    },
    passkeyCredential: {
      async create() {
        calls.passkeyCreate += 1;
        throw new Error('Unexpected passkey creation');
      },
    },
    totpCredential: {
      async create() {
        calls.totpCreate += 1;
        throw new Error('Unexpected TOTP creation');
      },
    },
    async $transaction(callback) {
      return callback(prisma);
    },
  };

  return { prisma, calls };
}

async function startRegistrationApp(t, createUser) {
  const { prisma, calls } = createPrismaMock(createUser);
  const { logger, entries } = createCaptureLogger();
  const app = createApp(loadSecurityConfig({ NODE_ENV: 'test' }), { logger, prisma });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');

  t.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  });

  const address = server.address();
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    calls,
    entries,
  };
}

function sendRegistration(baseUrl, { body, contentType = 'application/json', rawBody } = {}) {
  return fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: {
      'Content-Type': contentType,
      'X-Request-Id': requestId,
    },
    body: rawBody ?? JSON.stringify(body),
  });
}

function assertErrorBody(response, body, statusCode, code) {
  assert.equal(response.status, statusCode);
  assert.deepEqual(Object.keys(body), ['error']);
  assert.deepEqual(Object.keys(body.error).sort(), ['code', 'message', 'requestId']);
  assert.equal(body.error.code, code);
  assert.equal(typeof body.error.message, 'string');
  assert.equal(body.error.requestId, requestId);
  assert.equal(response.headers.get('x-request-id'), requestId);
  assert.equal(response.headers.get('set-cookie'), null);
}

const GENERIC_REGISTRATION_BODY = {
  status: 'accepted',
  message:
    'Registration request accepted. If this email can be used, the account is ready to sign in.',
};

test('successful registration returns a generic 202 without a user projection', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, {
    body: { email: 'user@example.com' },
  });
  const body = await response.json();

  assert.equal(response.status, 202);
  assert.deepEqual(body, GENERIC_REGISTRATION_BODY);
  assert.equal(response.headers.get('x-request-id'), requestId);
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(calls.userCreate.length, 1);
});

test('registration trims and lowercases the email before creating the user', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, {
    body: { email: '  Researcher@Example.COM  ' },
  });
  const body = await response.json();

  assert.equal(response.status, 202);
  assert.deepEqual(body, GENERIC_REGISTRATION_BODY);
  assert.deepEqual(calls.userCreate[0].data, { email: 'researcher@example.com' });
});

test('empty and whitespace-only emails return 400 without a database call', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);

  for (const email of ['', '   ']) {
    const response = await sendRegistration(baseUrl, { body: { email } });
    const body = await response.json();
    assertErrorBody(response, body, 400, 'VALIDATION_ERROR');
  }

  assert.equal(calls.userCreate.length, 0);
});

test('malformed emails return 400 without a database call', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);

  for (const email of ['not-an-email', 'user@localhost', 'user@example..com']) {
    const response = await sendRegistration(baseUrl, { body: { email } });
    const body = await response.json();
    assertErrorBody(response, body, 400, 'VALIDATION_ERROR');
  }

  assert.equal(calls.userCreate.length, 0);
});

test('excessively long emails return 400 without a database call', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, {
    body: { email: `${'a'.repeat(321)}@example.com` },
  });
  const body = await response.json();

  assertErrorBody(response, body, 400, 'VALIDATION_ERROR');
  assert.equal(calls.userCreate.length, 0);
});

test('unexpected client-controlled fields are rejected', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, {
    body: {
      email: 'user@example.com',
      displayName: 'User',
      status: 'DISABLED',
      role: 'admin',
      id: userId,
      createdAt: createdAt.toISOString(),
      updatedAt: createdAt.toISOString(),
      deletedAt: createdAt.toISOString(),
    },
  });
  const body = await response.json();

  assertErrorBody(response, body, 400, 'VALIDATION_ERROR');
  assert.equal(calls.userCreate.length, 0);
});

test('password and passwordHash fields are rejected and never logged', async (t) => {
  const { baseUrl, calls, entries } = await startRegistrationApp(t);
  const secret = 'password-input-secret-sentinel';

  for (const field of ['password', 'passwordHash']) {
    const response = await sendRegistration(baseUrl, {
      body: { email: 'user@example.com', [field]: secret },
    });
    const body = await response.json();
    const responseText = JSON.stringify(body);

    assertErrorBody(response, body, 400, 'VALIDATION_ERROR');
    assert.equal(responseText.includes(secret), false);
  }

  assert.equal(calls.userCreate.length, 0);
  assert.equal(JSON.stringify(entries).includes(secret), false);
});

test('duplicate email returns the same generic 202 without exposing Prisma details', async (t) => {
  const databaseSecret = 'prisma-error-secret-sentinel';
  const { baseUrl, entries } = await startRegistrationApp(t, () => {
    throw Object.assign(new Error(databaseSecret), {
      code: 'P2002',
      meta: { target: ['email'] },
    });
  });
  const response = await sendRegistration(baseUrl, {
    body: { email: 'duplicate@example.com' },
  });
  const body = await response.json();
  const responseText = JSON.stringify(body);

  assert.equal(response.status, 202);
  assert.deepEqual(body, GENERIC_REGISTRATION_BODY);
  assert.equal(responseText.includes(databaseSecret), false);
  assert.equal(responseText.includes('P2002'), false);
  assert.equal(responseText.includes('duplicate@example.com'), false);
  assert.equal(JSON.stringify(entries).includes(databaseSecret), false);
});

test('new and existing emails produce indistinguishable registration responses', async (t) => {
  const newEmail = await startRegistrationApp(t);
  const created = await sendRegistration(newEmail.baseUrl, {
    body: { email: 'fresh@example.com' },
  });

  const existingEmail = await startRegistrationApp(t, () => {
    throw Object.assign(new Error('unique violation'), {
      code: 'P2002',
      meta: { target: ['email'] },
    });
  });
  const duplicate = await sendRegistration(existingEmail.baseUrl, {
    body: { email: 'taken@example.com' },
  });

  assert.equal(created.status, duplicate.status);
  assert.deepEqual(
    Object.keys(await created.json()).sort(),
    Object.keys(await duplicate.json()).sort(),
  );
});

test('database create failures return a sanitized 503 response', async (t) => {
  const connectionSecret = 'postgresql://user:password@database.invalid/research';
  const { baseUrl, entries } = await startRegistrationApp(t, () => {
    throw new Error(`Connection failed: ${connectionSecret}`);
  });
  const response = await sendRegistration(baseUrl, {
    body: { email: 'user@example.com' },
  });
  const body = await response.json();
  const responseText = JSON.stringify(body);

  assertErrorBody(response, body, 503, 'DATABASE_UNAVAILABLE');
  assert.equal(body.error.message, 'Registration is temporarily unavailable');
  assert.equal(responseText.includes(connectionSecret), false);
  assert.equal(responseText.includes('stack'), false);
  assert.equal(JSON.stringify(entries).includes(connectionSecret), false);
});

test('unrelated unique-constraint errors are not classified as duplicate email', async (t) => {
  const { baseUrl } = await startRegistrationApp(t, () => {
    throw Object.assign(new Error('Unrelated unique violation'), {
      code: 'P2002',
      meta: { target: ['id'] },
    });
  });
  const response = await sendRegistration(baseUrl, {
    body: { email: 'user@example.com' },
  });
  const body = await response.json();

  assertErrorBody(response, body, 503, 'DATABASE_UNAVAILABLE');
});

test('registration creates no session, passkey, or TOTP record', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, {
    body: { email: 'user@example.com' },
  });
  await response.json();

  assert.equal(response.status, 202);
  assert.equal(calls.userCreate.length, 1);
  assert.equal(calls.sessionCreate, 0);
  assert.equal(calls.passkeyCreate, 0);
  assert.equal(calls.totpCreate, 0);
});

test('registration never issues an authentication cookie', async (t) => {
  const { baseUrl } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, {
    body: { email: 'user@example.com' },
  });
  await response.json();

  assert.equal(response.status, 202);
  assert.equal(response.headers.get('set-cookie'), null);
});

test('error responses and logs exclude sensitive request and database data', async (t) => {
  const databaseSecret = 'database-connection-secret-sentinel';
  const { baseUrl, entries } = await startRegistrationApp(t, () => {
    throw new Error(databaseSecret);
  });
  const response = await sendRegistration(baseUrl, {
    body: { email: 'private-user@example.com' },
  });
  const body = await response.json();
  const observableText = JSON.stringify({ body, entries });

  assertErrorBody(response, body, 503, 'DATABASE_UNAVAILABLE');
  assert.equal(observableText.includes(databaseSecret), false);
  assert.equal(observableText.includes('private-user@example.com'), false);
  assert.equal(observableText.includes('DATABASE_URL'), false);
});

test('registration never returns internal user fields', async (t) => {
  const { baseUrl } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, {
    body: { email: 'user@example.com' },
  });
  const body = await response.json();

  assert.deepEqual(Object.keys(body).sort(), ['message', 'status']);
  assert.equal(JSON.stringify(body).includes('internal-password-hash-sentinel'), false);
  assert.equal(JSON.stringify(body).includes('updatedAt'), false);
  assert.equal(JSON.stringify(body).includes('deletedAt'), false);
});

test('Prisma create receives only normalized email data and the safe select projection', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, {
    body: { email: '  Exact@Example.COM  ' },
  });
  await response.json();

  assert.equal(response.status, 202);
  assert.deepEqual(calls.userCreate, [{
    data: { email: 'exact@example.com' },
    select: {
      id: true,
      email: true,
      status: true,
      createdAt: true,
    },
  }]);
});

test('request and error logs exclude email addresses', async (t) => {
  const email = 'private-log-check@example.com';
  const { baseUrl, entries } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, { body: { email } });
  await response.json();

  assert.equal(response.status, 202);
  assert.equal(entries.log.length, 1);
  assert.equal(entries.error.length, 0);
  assert.equal(JSON.stringify(entries).includes(email), false);
  assert.deepEqual(entries.log[0], {
    event: 'request_complete',
    requestId,
    method: 'POST',
    route: '/api/auth/register',
    status: 202,
    durationMs: entries.log[0].durationMs,
  });
});

test('health behavior remains unchanged with registration wired into the app', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);
  const response = await fetch(`${baseUrl}/api/health`, {
    headers: { 'X-Request-Id': requestId },
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.deepEqual(body, { status: 'ok' });
  assert.equal(response.headers.get('x-request-id'), requestId);
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal(calls.userCreate.length, 0);
  assert.equal(calls.sessionCreate, 0);
});

test('registration rejects non-JSON request bodies', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, {
    contentType: 'text/plain',
    rawBody: '{"email":"user@example.com"}',
  });
  const body = await response.json();

  assertErrorBody(response, body, 415, 'UNSUPPORTED_MEDIA_TYPE');
  assert.equal(calls.userCreate.length, 0);
});

test('registration requires a JSON object containing the email property', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);

  for (const rawBody of ['{}', '[]', 'null']) {
    const response = await sendRegistration(baseUrl, { rawBody });
    const body = await response.json();
    assertErrorBody(response, body, 400, 'VALIDATION_ERROR');
  }

  assert.equal(calls.userCreate.length, 0);
});

test('malformed JSON still returns INVALID_JSON without a database call', async (t) => {
  const { baseUrl, calls } = await startRegistrationApp(t);
  const response = await sendRegistration(baseUrl, { rawBody: '{' });
  const body = await response.json();

  assertErrorBody(response, body, 400, 'INVALID_JSON');
  assert.equal(calls.userCreate.length, 0);
});
