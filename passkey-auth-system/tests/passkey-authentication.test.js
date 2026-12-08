import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import test from 'node:test';

import { createApp } from '../server/app.js';
import { loadSecurityConfig } from '../server/security/config.js';
import { createAuthenticationFixture } from './helpers/webauthn-fixture.js';

const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const otherUserId = '2f6d62d6-3c0f-4e85-a17b-6f9e55c1b8d3';
const ceremonyId = '619cd7e8-8108-4e2a-b8b4-8f7c2d4f58d1';
const sessionId = '11111111-1111-4111-8111-111111111111';
const requestId = 'passkey_authentication_test_123';

function createPrisma({
  passkey = null,
  userActive = true,
} = {}) {
  const state = {
    challenge: null,
    events: [],
    passkey,
    sessions: [],
  };

  const prisma = {
    passkeyAuthenticationChallenge: {
      async create({ data }) {
        state.challenge = {
          id: ceremonyId,
          challenge: Buffer.from(data.challenge),
          createdAt: new Date(),
          expiresAt: data.expiresAt,
          consumedAt: null,
        };

        return { id: ceremonyId };
      },
      async findUnique({ where }) {
        if (state.challenge === null || state.challenge.id !== where.id) {
          return null;
        }

        return structuredClone(state.challenge);
      },
    },
    passkeyCredential: {
      async findUnique({ where }) {
        if (
          state.passkey === null ||
          !state.passkey.credentialId.equals(where.credentialId)
        ) {
          return null;
        }

        return structuredClone(state.passkey);
      },
      async updateMany({ where, data }) {
        const record = state.passkey;

        if (
          record === null ||
          record.id !== where.id ||
          record.revokedAt !== null ||
          record.signCounter !== where.signCounter
        ) {
          return { count: 0 };
        }

        record.signCounter = data.signCounter;
        record.lastUsedAt = data.lastUsedAt;
        record.deviceType = data.deviceType;
        record.backupEligible = data.backupEligible;
        record.backupState = data.backupState;

        return { count: 1 };
      },
    },
    securityEvent: {
      async create({ data }) {
        state.events.push(data);
        return { id: `event-${state.events.length}` };
      },
    },
    session: {
      async create({ data }) {
        const createdAt = new Date();
        const session = {
          id: sessionId,
          ...data,
          createdAt,
          lastSeenAt: createdAt,
          idleExpiresAt: new Date(createdAt.getTime() + 30 * 60 * 1000),
          expiresAt: new Date(createdAt.getTime() + 8 * 60 * 60 * 1000),
        };

        state.sessions.push(session);
        return session;
      },
    },
    async $queryRaw(strings, ...values) {
      const sql = strings.join('?');

      if (sql.includes('UPDATE "passkey_authentication_challenges"')) {
        const challenge = state.challenge;

        if (
          challenge === null ||
          challenge.id !== values[0] ||
          challenge.consumedAt !== null ||
          challenge.expiresAt.getTime() <= Date.now()
        ) {
          return [];
        }

        challenge.consumedAt = new Date();
        return [{ id: challenge.id }];
      }

      if (sql.includes('FROM "users"') && sql.includes('FOR UPDATE')) {
        return userActive ? [{ id: userId }] : [];
      }

      throw new Error(`Unsupported raw query: ${sql}`);
    },
    async $transaction(callback) {
      return callback(prisma);
    },
  };

  return { prisma, state };
}

function passkeyRecord(fixture, {
  ownerId = userId,
  status = 'ACTIVE',
  revokedAt = null,
  signCounter = 5n,
} = {}) {
  return {
    id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    userId: ownerId,
    credentialId: fixture.credentialId,
    publicKey: fixture.publicKey,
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
      id: ownerId,
      email: ownerId === userId
        ? 'researcher@example.com'
        : 'other@example.com',
      displayName: 'Researcher',
      status,
      deletedAt: null,
    },
  };
}

async function startApp(t, prisma, env = {}) {
  const logs = [];
  const logger = {
    log(value) {
      logs.push(JSON.parse(value));
    },
    error(value) {
      logs.push(JSON.parse(value));
    },
  };
  const config = loadSecurityConfig({ NODE_ENV: 'test', ...env });
  const app = createApp(config, { logger, prisma });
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
    logs,
  };
}

async function requestOptions(baseUrl) {
  const response = await fetch(`${baseUrl}/api/auth/passkey/login/options`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Request-Id': requestId,
    },
    body: '{}',
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(typeof body.ceremonyId, 'string');
  assert.equal(typeof body.options.challenge, 'string');
  assert.match(response.headers.get('cache-control') ?? '', /no-store/);

  return { body, response };
}

async function verify(baseUrl, body) {
  return fetch(`${baseUrl}/api/auth/passkey/login/verify`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Request-Id': requestId,
    },
    body: JSON.stringify(body),
  });
}

test('a valid assertion authenticates, advances the counter, and starts a session', async (t) => {
  const { prisma, state } = createPrisma();
  const { baseUrl, config, logs } = await startApp(t, prisma);
  const options = await requestOptions(baseUrl);
  const fixture = createAuthenticationFixture({
    challenge: Buffer.from(options.body.options.challenge, 'base64url'),
    credentialId: randomBytes(32),
    counter: 6,
    origin: config.webauthn.origin,
    rpId: config.webauthn.rpId,
    userHandle: userId,
  });

  state.passkey = passkeyRecord(fixture);

  const response = await verify(baseUrl, {
    ceremonyId: options.body.ceremonyId,
    response: fixture.responseJSON,
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.status, 'authenticated');
  assert.equal(body.authMethod, 'PASSKEY');
  assert.equal(body.user.id, userId);
  assert.equal(response.headers.getSetCookie().length, 2);

  const [sessionCookie, csrfCookie] = response.headers.getSetCookie();
  assert.match(sessionCookie, /^passkey_session=/);
  assert.match(sessionCookie, /HttpOnly/);
  assert.match(sessionCookie, /SameSite=strict/);
  assert.doesNotMatch(csrfCookie, /HttpOnly/);

  assert.equal(state.sessions.length, 1);
  assert.equal(state.sessions[0].userId, userId);
  assert.equal(state.sessions[0].authMethod, 'PASSKEY');
  assert.equal(state.passkey.signCounter, 6n);
  assert.ok(state.passkey.lastUsedAt instanceof Date);
  assert.ok(state.challenge.consumedAt instanceof Date);
  assert.equal(
    state.events.some(
      (event) =>
        event.eventType === 'LOGIN_SUCCEEDED' &&
        event.authMethod === 'PASSKEY' &&
        event.outcome === 'SUCCESS',
    ),
    true,
  );

  const serializedResponse = JSON.stringify(body);
  const serializedLogs = JSON.stringify(logs);
  const serializedState = JSON.stringify(state.events);

  for (const secret of [
    options.body.options.challenge,
    fixture.responseJSON.response.signature,
    fixture.responseJSON.response.authenticatorData,
    fixture.responseJSON.response.clientDataJSON,
    'publicKey',
    'signCounter',
    sessionCookie,
  ]) {
    assert.equal(serializedResponse.includes(secret), false);
    assert.equal(serializedLogs.includes(secret), false);
    assert.equal(serializedState.includes(secret), false);
  }
});

test('an assertion from the wrong origin is rejected and cannot create a session', async (t) => {
  const { prisma, state } = createPrisma();
  const { baseUrl, config } = await startApp(t, prisma);
  const options = await requestOptions(baseUrl);
  const fixture = createAuthenticationFixture({
    challenge: Buffer.from(options.body.options.challenge, 'base64url'),
    origin: 'https://attacker.example',
    rpId: config.webauthn.rpId,
    userHandle: userId,
  });

  state.passkey = passkeyRecord(fixture);

  const response = await verify(baseUrl, {
    ceremonyId: options.body.ceremonyId,
    response: fixture.responseJSON,
  });
  const body = await response.json();

  assert.equal(response.status, 401);
  assert.equal(body.error.code, 'AUTHENTICATION_FAILED');
  assert.equal(response.headers.getSetCookie().length, 0);
  assert.equal(state.sessions.length, 0);
  assert.ok(state.challenge.consumedAt instanceof Date);
  assert.equal(
    state.events.some(
      (event) =>
        event.eventType === 'PASSKEY_AUTHENTICATION_FAILED' &&
        event.reasonCode === 'SIGNATURE_VERIFICATION_FAILED',
    ),
    true,
  );
});

test('an assertion for the wrong RP ID is rejected and cannot create a session', async (t) => {
  const { prisma, state } = createPrisma();
  const { baseUrl, config } = await startApp(t, prisma);
  const options = await requestOptions(baseUrl);
  const fixture = createAuthenticationFixture({
    challenge: Buffer.from(options.body.options.challenge, 'base64url'),
    origin: config.webauthn.origin,
    rpId: 'attacker.example',
    userHandle: userId,
  });

  state.passkey = passkeyRecord(fixture);

  const response = await verify(baseUrl, {
    ceremonyId: options.body.ceremonyId,
    response: fixture.responseJSON,
  });
  const body = await response.json();

  assert.equal(response.status, 401);
  assert.equal(body.error.code, 'AUTHENTICATION_FAILED');
  assert.equal(state.sessions.length, 0);
});

test('expired and reused authentication challenges are rejected', async (t) => {
  const expiredCase = createPrisma();
  const expiredApp = await startApp(t, expiredCase.prisma);
  const expiredOptions = await requestOptions(expiredApp.baseUrl);
  const expiredFixture = createAuthenticationFixture({
    challenge: Buffer.from(expiredOptions.body.options.challenge, 'base64url'),
    origin: expiredApp.config.webauthn.origin,
    rpId: expiredApp.config.webauthn.rpId,
    userHandle: userId,
  });

  expiredCase.state.passkey = passkeyRecord(expiredFixture);
  expiredCase.state.challenge.expiresAt = new Date(Date.now() - 1_000);

  const expired = await verify(expiredApp.baseUrl, {
    ceremonyId: expiredOptions.body.ceremonyId,
    response: expiredFixture.responseJSON,
  });
  assert.equal(expired.status, 400);
  assert.equal((await expired.json()).error.code, 'INVALID_AUTHENTICATION_CHALLENGE');
  assert.equal(expiredCase.state.sessions.length, 0);

  const reusedCase = createPrisma();
  const reusedApp = await startApp(t, reusedCase.prisma);
  const reusedOptions = await requestOptions(reusedApp.baseUrl);
  const reusedFixture = createAuthenticationFixture({
    challenge: Buffer.from(reusedOptions.body.options.challenge, 'base64url'),
    origin: reusedApp.config.webauthn.origin,
    rpId: reusedApp.config.webauthn.rpId,
    userHandle: userId,
  });

  reusedCase.state.passkey = passkeyRecord(reusedFixture);

  const first = await verify(reusedApp.baseUrl, {
    ceremonyId: reusedOptions.body.ceremonyId,
    response: reusedFixture.responseJSON,
  });
  assert.equal(first.status, 200);
  assert.equal(reusedCase.state.sessions.length, 1);

  const second = await verify(reusedApp.baseUrl, {
    ceremonyId: reusedOptions.body.ceremonyId,
    response: reusedFixture.responseJSON,
  });
  assert.equal(second.status, 400);
  assert.equal(
    (await second.json()).error.code,
    'INVALID_AUTHENTICATION_CHALLENGE',
  );
  assert.equal(reusedCase.state.sessions.length, 1);
});

test('a credential cannot be used with another user handle', async (t) => {
  const { prisma, state } = createPrisma();
  const { baseUrl, config } = await startApp(t, prisma);
  const options = await requestOptions(baseUrl);
  const fixture = createAuthenticationFixture({
    challenge: Buffer.from(options.body.options.challenge, 'base64url'),
    origin: config.webauthn.origin,
    rpId: config.webauthn.rpId,
    userHandle: otherUserId,
  });

  state.passkey = passkeyRecord(fixture, { ownerId: userId });

  const response = await verify(baseUrl, {
    ceremonyId: options.body.ceremonyId,
    response: fixture.responseJSON,
  });
  const body = await response.json();

  assert.equal(response.status, 401);
  assert.equal(body.error.code, 'AUTHENTICATION_FAILED');
  assert.equal(state.sessions.length, 0);
  assert.equal(
    state.events.some(
      (event) =>
        event.eventType === 'PASSKEY_AUTHENTICATION_FAILED' &&
        event.reasonCode === 'USER_HANDLE_MISMATCH',
    ),
    true,
  );
});

test('a substituted credential signature is rejected', async (t) => {
  const { prisma, state } = createPrisma();
  const { baseUrl, config } = await startApp(t, prisma);
  const options = await requestOptions(baseUrl);
  const credentialId = randomBytes(32);
  const registered = createAuthenticationFixture({
    challenge: Buffer.from(options.body.options.challenge, 'base64url'),
    credentialId,
    origin: config.webauthn.origin,
    rpId: config.webauthn.rpId,
    userHandle: userId,
  });
  const substituted = createAuthenticationFixture({
    challenge: Buffer.from(options.body.options.challenge, 'base64url'),
    credentialId,
    origin: config.webauthn.origin,
    rpId: config.webauthn.rpId,
    userHandle: userId,
  });

  state.passkey = passkeyRecord(registered);

  const response = await verify(baseUrl, {
    ceremonyId: options.body.ceremonyId,
    response: substituted.responseJSON,
  });
  const body = await response.json();

  assert.equal(response.status, 401);
  assert.equal(body.error.code, 'AUTHENTICATION_FAILED');
  assert.equal(response.headers.getSetCookie().length, 0);
  assert.equal(state.sessions.length, 0);
});

test('a revoked credential or disabled owner is rejected before verification', async (t) => {
  for (const options of [
    { revokedAt: new Date('2026-12-01T00:00:00.000Z') },
    { status: 'DISABLED' },
  ]) {
    const { prisma, state } = createPrisma();
    const { baseUrl, config } = await startApp(t, prisma);
    const loginOptions = await requestOptions(baseUrl);
    const fixture = createAuthenticationFixture({
      challenge: Buffer.from(loginOptions.body.options.challenge, 'base64url'),
      origin: config.webauthn.origin,
      rpId: config.webauthn.rpId,
      userHandle: userId,
    });

    state.passkey = passkeyRecord(fixture, options);

    const response = await verify(baseUrl, {
      ceremonyId: loginOptions.body.ceremonyId,
      response: fixture.responseJSON,
    });
    const body = await response.json();

    assert.equal(response.status, 401);
    assert.equal(body.error.code, 'AUTHENTICATION_FAILED');
    assert.equal(response.headers.getSetCookie().length, 0);
    assert.equal(state.sessions.length, 0);
  }
});

test('production authentication cookies are marked Secure', async (t) => {
  const { prisma, state } = createPrisma();
  const { baseUrl, config } = await startApp(t, prisma, {
    NODE_ENV: 'production',
    WEBAUTHN_ORIGIN: 'https://localhost',
    TOTP_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64url'),
    TOTP_RECOVERY_PEPPER: Buffer.alloc(32, 9).toString('base64url'),
  });
  const options = await requestOptions(baseUrl);
  const fixture = createAuthenticationFixture({
    challenge: Buffer.from(options.body.options.challenge, 'base64url'),
    origin: config.webauthn.origin,
    rpId: config.webauthn.rpId,
    userHandle: userId,
  });

  state.passkey = passkeyRecord(fixture);

  const response = await verify(baseUrl, {
    ceremonyId: options.body.ceremonyId,
    response: fixture.responseJSON,
  });
  const [sessionCookie, csrfCookie] = response.headers.getSetCookie();

  assert.equal(response.status, 200);
  assert.match(sessionCookie, /; Secure/);
  assert.match(csrfCookie, /; Secure/);
  assert.equal(state.sessions.length, 1);
});
