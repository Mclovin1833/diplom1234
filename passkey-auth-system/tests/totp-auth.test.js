import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import test from 'node:test';

import argon2 from 'argon2';

import { createApp } from '../server/app.js';
import { loadSecurityConfig } from '../server/security/config.js';
import {
  decryptTotpSecret,
  encryptTotpSecret,
  generateRecoveryCodes,
  generateTotpCode,
  generateTotpSecret,
  hashRecoveryCode,
} from '../server/security/totp-crypto.js';

const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const otherUserId = '9e3a64d5-9b1f-4a56-8e5a-a9b4a96f75d2';
const email = 'researcher@example.com';
const otherEmail = 'observer@example.com';
const password = 'correct horse battery staple';

const sessionToken = randomBytes(32).toString('base64url');
const otherSessionToken = randomBytes(32).toString('base64url');
const additionalSessionToken = randomBytes(32).toString('base64url');
const csrfToken = randomBytes(32).toString('base64url');
const otherCsrfToken = randomBytes(32).toString('base64url');

const silentLogger = {
  log() {},
  error() {},
};

const argon2Options = {
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
};

const passwordHash = await argon2.hash(password, argon2Options);

function futureDate(minutes = 10) {
  return new Date(Date.now() + minutes * 60 * 1000);
}

function sha256(value) {
  return createHash('sha256').update(value, 'utf8').digest();
}

function clone(value) {
  if (value === null || value === undefined) {
    return value;
  }

  if (Buffer.isBuffer(value)) {
    return Buffer.from(value);
  }

  if (value instanceof Date) {
    return new Date(value.getTime());
  }

  if (Array.isArray(value)) {
    return value.map(clone);
  }

  if (typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, clone(item)]),
    );
  }

  return value;
}

function userRecord(id, userEmail) {
  return {
    id,
    email: userEmail,
    displayName: null,
    passwordHash,
    status: 'ACTIVE',
    deletedAt: null,
    createdAt: new Date('2026-12-03T10:00:00.000Z'),
    updatedAt: new Date('2026-12-03T10:00:00.000Z'),
  };
}

function createPrisma() {
  const state = {
    users: [],
    sessions: [],
    totpCredentials: [],
    totpLoginChallenges: [],
    totpRecoveryCodes: [],
    securityEvents: [],
  };

  function findUserById(id) {
    return state.users.find((user) => user.id === id);
  }

  function credentialForUser(id) {
    return state.totpCredentials.find(
      (credential) => credential.userId === id,
    );
  }

  function userWithTotp(user) {
    const credential = credentialForUser(user.id);

    return {
      ...clone(user),
      totp:
        credential === undefined
          ? null
          : clone(credential),
    };
  }

  function sessionWithUser(session) {
    const user = findUserById(session.userId);

    return {
      ...clone(session),
      user:
        user === undefined
          ? null
          : {
              id: user.id,
              email: user.email,
              displayName: user.displayName,
              status: user.status,
            },
    };
  }

  function matchesStepWhere(credential, where) {
    if (Array.isArray(where.OR)) {
      const matches = where.OR.some((condition) => {
        if (condition.lastUsedStep === null) {
          return credential.lastUsedStep === null;
        }

        return (
          condition.lastUsedStep?.lt !== undefined &&
          (credential.lastUsedStep === null ||
            BigInt(credential.lastUsedStep) <
              BigInt(condition.lastUsedStep.lt))
        );
      });

      if (!matches) {
        return false;
      }
    }

    return true;
  }

  const prisma = {
    user: {
      async findUnique(args) {
        const user =
          args.where.id !== undefined
            ? findUserById(args.where.id)
            : state.users.find(
                (item) => item.email === args.where.email,
              );

        return user === undefined ? null : userWithTotp(user);
      },
    },
    session: {
      async findFirst(args) {
        const session = state.sessions.find(
          (item) =>
            item.tokenHash.equals(args.where.tokenHash) &&
            item.revokedAt === null &&
            item.expiresAt.getTime() > Date.now() &&
            item.idleExpiresAt.getTime() > Date.now(),
        );

        return session === undefined ? null : { id: session.id };
      },
      async findUnique(args) {
        const session = state.sessions.find(
          (item) => item.id === args.where.id,
        );

        return session === undefined
          ? null
          : sessionWithUser(session);
      },
      async create(args) {
        const now = new Date();
        const session = {
          id: randomUUID(),
          createdAt: now,
          lastSeenAt: now,
          idleExpiresAt: futureDate(30),
          expiresAt: futureDate(480),
          revokedAt: null,
          revocationReason: null,
          ...clone(args.data),
        };

        state.sessions.push(session);

        return clone(session);
      },
      async findMany(args) {
        return state.sessions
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
            session.expiresAt.getTime() > args.where.expiresAt.gt.getTime())
          .filter((session) =>
            args.where.idleExpiresAt?.gt === undefined ||
            session.idleExpiresAt.getTime() >
              args.where.idleExpiresAt.gt.getTime())
          .map((session) => ({
            id: session.id,
            authMethod: session.authMethod,
          }));
      },
      async updateMany(args) {
        const session = state.sessions.find(
          (item) =>
            item.id === args.where.id &&
            (args.where.userId === undefined ||
              item.userId === args.where.userId) &&
            item.revokedAt === null,
        );

        if (session === undefined) {
          return { count: 0 };
        }

        Object.assign(session, clone(args.data));
        return { count: 1 };
      },
    },
    passkeyCredential: {
      async count() {
        return 0;
      },
    },
    securityEvent: {
      async create(args) {
        const event = {
          id: randomUUID(),
          createdAt: new Date(),
          ...clone(args.data),
        };

        state.securityEvents.push(event);
        return clone(event);
      },
      async findFirst(args) {
        const events = state.securityEvents.filter(
          (event) =>
            event.userId === args.where.userId &&
            event.eventType === args.where.eventType &&
            event.outcome === args.where.outcome,
        );

        return events.length === 0
          ? null
          : { createdAt: events[events.length - 1].createdAt };
      },
    },
    totpCredential: {
      async findUnique(args) {
        const credential =
          args.where.userId !== undefined
            ? credentialForUser(args.where.userId)
            : state.totpCredentials.find(
                (item) => item.id === args.where.id,
              );

        return credential === undefined ? null : clone(credential);
      },
      async upsert(args) {
        const existing = credentialForUser(args.where.userId);

        if (existing !== undefined) {
          Object.assign(existing, clone(args.update));
          existing.updatedAt = new Date();
          return clone(existing);
        }

        const now = new Date();
        const created = {
          id: randomUUID(),
          createdAt: now,
          updatedAt: now,
          ...clone(args.create),
        };

        state.totpCredentials.push(created);
        return clone(created);
      },
      async updateMany(args) {
        let count = 0;

        for (const credential of state.totpCredentials) {
          if (
            args.where.id !== undefined &&
            credential.id !== args.where.id
          ) {
            continue;
          }

          if (
            args.where.userId !== undefined &&
            credential.userId !== args.where.userId
          ) {
            continue;
          }

          if (
            args.where.enabled !== undefined &&
            credential.enabled !== args.where.enabled
          ) {
            continue;
          }

          if (
            args.where.pendingExpiresAt?.gt instanceof Date &&
            !(
              credential.pendingExpiresAt instanceof Date &&
              credential.pendingExpiresAt.getTime() >
                args.where.pendingExpiresAt.gt.getTime()
            )
          ) {
            continue;
          }

          if (!matchesStepWhere(credential, args.where)) {
            continue;
          }

          Object.assign(credential, clone(args.data));
          credential.updatedAt = new Date();
          count += 1;
        }

        return { count };
      },
      async deleteMany(args) {
        let count = 0;

        state.totpCredentials = state.totpCredentials.filter(
          (credential) => {
            const matches =
              (args.where.id === undefined ||
                credential.id === args.where.id) &&
              (args.where.userId === undefined ||
                credential.userId === args.where.userId) &&
              (args.where.enabled === undefined ||
                credential.enabled === args.where.enabled);

            if (matches) {
              count += 1;
            }

            return !matches;
          },
        );

        return { count };
      },
    },
    totpLoginChallenge: {
      async create(args) {
        const challenge = {
          id: randomUUID(),
          createdAt: new Date(),
          consumedAt: null,
          failedAttempts: 0,
          lastFailedAt: null,
          ...clone(args.data),
        };

        state.totpLoginChallenges.push(challenge);
        return clone(challenge);
      },
      async deleteMany(args) {
        let count = 0;

        state.totpLoginChallenges =
          state.totpLoginChallenges.filter((challenge) => {
            const matches =
              (args.where.id === undefined ||
                challenge.id === args.where.id) &&
              (args.where.userId === undefined ||
                challenge.userId === args.where.userId) &&
              (args.where.consumedAt === undefined ||
                challenge.consumedAt === args.where.consumedAt);

            if (matches) {
              count += 1;
            }

            return !matches;
          });

        return { count };
      },
      async findUnique(args) {
        const challenge =
          args.where.id !== undefined
            ? state.totpLoginChallenges.find(
                (item) => item.id === args.where.id,
              )
            : state.totpLoginChallenges.find(
                (item) =>
                  item.tokenHash.equals(args.where.tokenHash),
              );

        if (challenge === undefined) {
          return null;
        }

        const user = findUserById(challenge.userId);

        return {
          ...clone(challenge),
          user:
            user === undefined
              ? null
              : userWithTotp(user),
        };
      },
      async updateMany(args) {
        let count = 0;

        for (const challenge of state.totpLoginChallenges) {
          if (
            args.where.id !== undefined &&
            challenge.id !== args.where.id
          ) {
            continue;
          }

          if (
            args.where.consumedAt === null &&
            challenge.consumedAt !== null
          ) {
            continue;
          }

          if (
            args.where.expiresAt?.gt instanceof Date &&
            !(
              challenge.expiresAt instanceof Date &&
              challenge.expiresAt.getTime() >
                args.where.expiresAt.gt.getTime()
            )
          ) {
            continue;
          }

          if (
            args.where.failedAttempts?.lt !== undefined &&
            challenge.failedAttempts >= args.where.failedAttempts.lt
          ) {
            continue;
          }

          if (args.data.failedAttempts?.increment !== undefined) {
            challenge.failedAttempts += args.data.failedAttempts.increment;
          }

          if (args.data.lastFailedAt !== undefined) {
            challenge.lastFailedAt = clone(args.data.lastFailedAt);
          }

          if (args.data.consumedAt !== undefined) {
            challenge.consumedAt = clone(args.data.consumedAt);
          }

          count += 1;
        }

        return { count };
      },
    },
    totpRecoveryCode: {
      async createMany(args) {
        for (const row of args.data) {
          state.totpRecoveryCodes.push({
            id: randomUUID(),
            createdAt: new Date(),
            usedAt: null,
            ...clone(row),
          });
        }

        return { count: args.data.length };
      },
      async deleteMany(args) {
        let count = 0;

        state.totpRecoveryCodes = state.totpRecoveryCodes.filter(
          (code) => {
            const matches =
              args.where.userId === undefined ||
              code.userId === args.where.userId;

            if (matches) {
              count += 1;
            }

            return !matches;
          },
        );

        return { count };
      },
      async count(args) {
        return state.totpRecoveryCodes.filter(
          (code) =>
            code.userId === args.where.userId &&
            (args.where.usedAt !== null || code.usedAt === null),
        ).length;
      },
      async updateMany(args) {
        let count = 0;

        for (const code of state.totpRecoveryCodes) {
          if (
            code.userId !== args.where.userId ||
            !code.codeHash.equals(args.where.codeHash) ||
            (args.where.usedAt === null && code.usedAt !== null)
          ) {
            continue;
          }

          Object.assign(code, clone(args.data));
          count += 1;
        }

        return { count };
      },
    },
    async $queryRaw(strings, ...values) {
      const sql = strings.join(' ');

      if (sql.includes('UPDATE "sessions"')) {
        const session = state.sessions.find(
          (item) =>
            item.id === values[0] &&
            item.revokedAt === null,
        );

        if (session === undefined) {
          return [];
        }

        session.lastSeenAt = new Date();
        return [{ id: session.id }];
      }

      if (sql.includes('FROM "users"')) {
        const user = state.users.find(
          (item) =>
            item.id === values[0] &&
            item.status === 'ACTIVE' &&
            item.deletedAt === null,
        );

        return user === undefined ? [] : [{ id: user.id }];
      }

      return [];
    },
    async $transaction(callback) {
      return callback(prisma);
    },
  };

  return { prisma, state };
}

function seedUser(state, { id = userId, userEmail = email } = {}) {
  const user = userRecord(id, userEmail);
  state.users.push(user);
  return user;
}

function seedSession(
  state,
  {
    user,
    token = user.id === userId ? sessionToken : otherSessionToken,
    authMethod = 'PASSWORD',
  } = {},
) {
  const session = {
    id: randomUUID(),
    userId: user.id,
    tokenHash: sha256(token),
    authMethod,
    createdAt: new Date(),
    lastSeenAt: new Date(),
    idleExpiresAt: futureDate(30),
    expiresAt: futureDate(480),
    revokedAt: null,
    revocationReason: null,
  };

  state.sessions.push(session);
  return session;
}

function seedEnabledTotp(
  state,
  {
    user,
    secret = generateTotpSecret(),
    lastUsedStep = null,
    recoveryCodes = [],
  } = {},
  config,
) {
  const encrypted = encryptTotpSecret(
    secret,
    config.totp.encryptionKey,
  );
  const now = new Date();

  const credential = {
    id: randomUUID(),
    userId: user.id,
    secretCiphertext: encrypted.ciphertext,
    nonce: encrypted.nonce,
    authTag: encrypted.authTag,
    keyVersion: config.totp.encryptionKeyVersion,
    enabled: true,
    confirmedAt: now,
    pendingExpiresAt: null,
    lastUsedStep,
    createdAt: now,
    updatedAt: now,
  };

  state.totpCredentials.push(credential);

  for (const code of recoveryCodes) {
    state.totpRecoveryCodes.push({
      id: randomUUID(),
      userId: user.id,
      codeHash: hashRecoveryCode(code, config.totp.recoveryPepper),
      createdAt: now,
      usedAt: null,
    });
  }

  return credential;
}

function seedPendingTotp(state, user, config) {
  const secret = generateTotpSecret();
  const encrypted = encryptTotpSecret(
    secret,
    config.totp.encryptionKey,
  );
  const now = new Date();

  state.totpCredentials.push({
    id: randomUUID(),
    userId: user.id,
    secretCiphertext: encrypted.ciphertext,
    nonce: encrypted.nonce,
    authTag: encrypted.authTag,
    keyVersion: config.totp.encryptionKeyVersion,
    enabled: false,
    confirmedAt: null,
    pendingExpiresAt: futureDate(10),
    lastUsedStep: null,
    createdAt: now,
    updatedAt: now,
  });

  return secret;
}

function currentSecret(state, config, id = userId) {
  const credential = state.totpCredentials.find(
    (item) => item.userId === id,
  );

  return decryptTotpSecret({
    ciphertext: credential.secretCiphertext,
    nonce: credential.nonce,
    authTag: credential.authTag,
    key: config.totp.encryptionKey,
  });
}

async function startApp(t, prisma, config = loadSecurityConfig({ NODE_ENV: 'test' })) {
  const app = createApp(config, { logger: silentLogger, prisma });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');

  t.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  });

  return { baseUrl: `http://127.0.0.1:${server.address().port}`, config };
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

function deleteJson(baseUrl, path, body, headers = {}) {
  return fetch(`${baseUrl}${path}`, {
    method: 'DELETE',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

function authenticatedHeaders(token = sessionToken, csrf = csrfToken) {
  return {
    Cookie: `passkey_session=${token}; passkey_session_csrf=${csrf}`,
    'X-CSRF-Token': csrf,
    'X-Request-Id': 'totp_test',
  };
}

function cookieMap(response) {
  const result = new Map();

  for (const header of response.headers.getSetCookie()) {
    const [pair] = header.split(';');
    const index = pair.indexOf('=');

    if (index > 0) {
      result.set(pair.slice(0, index), pair.slice(index + 1));
    }
  }

  return result;
}

function cookieHeader(cookies) {
  return [...cookies.entries()]
    .filter(([, value]) => value !== '')
    .map(([name, value]) => `${name}=${value}`)
    .join('; ');
}

async function beginLoginChallenge(baseUrl, loginEmail = email) {
  const response = await postJson(baseUrl, '/api/auth/password/login', {
    email: loginEmail,
    password,
  });
  const body = await response.json();

  return { response, body, cookies: cookieMap(response) };
}

function verifyChallenge(baseUrl, cookies, csrf, code) {
  return postJson(
    baseUrl,
    '/api/auth/password/totp/verify',
    { code },
    {
      Cookie: cookieHeader(cookies),
      'X-CSRF-Token': csrf,
    },
  );
}

function eventsOfType(state, eventType) {
  return state.securityEvents.filter(
    (event) => event.eventType === eventType,
  );
}

test('enrollment encrypts the secret, returns a QR code, and hashes recovery codes', async (t) => {
  const { prisma, state } = createPrisma();
  const user = seedUser(state);
  seedSession(state, { user });
  const { baseUrl, config } = await startApp(t, prisma);

  const enrollResponse = await postJson(
    baseUrl,
    '/api/auth/totp/enroll',
    { currentPassword: password },
    authenticatedHeaders(),
  );
  const enrollment = await enrollResponse.json();

  assert.equal(enrollResponse.status, 200);
  assert.equal(enrollment.status, 'pending');
  assert.match(enrollment.secret, /^[A-Z2-7]{32}$/);
  assert.match(enrollment.otpauthUri, /^otpauth:\/\/totp\//);
  assert.match(enrollment.qrCodeDataUrl, /^data:image\/png;base64,/);

  const pending = state.totpCredentials[0];
  assert.equal(pending.enabled, false);
  assert.equal(
    pending.secretCiphertext.toString('utf8').includes(enrollment.secret),
    false,
  );
  assert.equal(currentSecret(state, config), enrollment.secret);
  assert.equal(eventsOfType(state, 'TOTP_ENROLLMENT_STARTED').length, 1);

  const code = generateTotpCode(enrollment.secret, Date.now());
  const confirmResponse = await postJson(
    baseUrl,
    '/api/auth/totp/confirm',
    { code },
    authenticatedHeaders(),
  );
  const confirmed = await confirmResponse.json();

  assert.equal(confirmResponse.status, 200);
  assert.equal(confirmed.status, 'enabled');
  assert.equal(confirmed.recoveryCodes.length, 10);
  assert.equal(new Set(confirmed.recoveryCodes).size, 10);
  assert.equal(state.totpCredentials[0].enabled, true);
  assert.equal(state.totpCredentials[0].pendingExpiresAt, null);
  assert.equal(state.totpRecoveryCodes.length, 10);

  for (const recoveryCode of confirmed.recoveryCodes) {
    assert.equal(
      state.totpRecoveryCodes.some(
        (row) =>
          row.codeHash.equals(Buffer.from(recoveryCode)) ||
          row.codeHash.toString('utf8').includes(recoveryCode),
      ),
      false,
    );
  }

  assert.equal(eventsOfType(state, 'TOTP_ENABLED').length, 1);

  const statusResponse = await fetch(`${baseUrl}/api/auth/totp/status`, {
    headers: authenticatedHeaders(),
  });
  const status = await statusResponse.json();

  assert.equal(statusResponse.status, 200);
  assert.equal(status.enabled, true);
  assert.equal(status.pending, false);
  assert.equal(status.recoveryCodesRemaining, 10);
  assert.equal('secret' in status, false);
  assert.equal('otpauthUri' in status, false);
  assert.equal(JSON.stringify(status).includes(enrollment.secret), false);
});

test('enrollment rejects bad passwords, expired pending state, and invalid codes', async (t) => {
  const { prisma, state } = createPrisma();
  const user = seedUser(state);
  seedSession(state, { user });
  const { baseUrl } = await startApp(t, prisma);

  const badPassword = await postJson(
    baseUrl,
    '/api/auth/totp/enroll',
    { currentPassword: 'incorrect password value' },
    authenticatedHeaders(),
  );
  assert.equal(badPassword.status, 400);
  assert.equal(
    (await badPassword.json()).error.code,
    'INVALID_CURRENT_PASSWORD',
  );

  const secret = seedPendingTotp(state, user, await startAppConfig());
  state.totpCredentials[0].pendingExpiresAt = new Date(Date.now() - 1_000);

  const expired = await postJson(
    baseUrl,
    '/api/auth/totp/confirm',
    { code: generateTotpCode(secret, Date.now()) },
    authenticatedHeaders(),
  );
  assert.equal(expired.status, 400);
  assert.equal(
    (await expired.json()).error.code,
    'TOTP_ENROLLMENT_EXPIRED',
  );
  assert.equal(state.totpCredentials.length, 0);

  const freshSecret = seedPendingTotp(state, user, await startAppConfig());
  const invalid = await postJson(
    baseUrl,
    '/api/auth/totp/confirm',
    { code: '000000' },
    authenticatedHeaders(),
  );
  assert.equal(invalid.status, 400);
  assert.equal((await invalid.json()).error.code, 'INVALID_TOTP_CODE');
  assert.equal(state.totpCredentials[0].enabled, false);
  assert.equal(eventsOfType(state, 'TOTP_VERIFICATION_FAILED').length, 1);

  const valid = await postJson(
    baseUrl,
    '/api/auth/totp/confirm',
    { code: generateTotpCode(freshSecret, Date.now()) },
    authenticatedHeaders(),
  );
  assert.equal(valid.status, 200);
});

// --startAppConfig cached helper used by tests that seed encrypted rows.
let cachedConfig;

async function startAppConfig() {
  cachedConfig ??= loadSecurityConfig({ NODE_ENV: 'test' });
  return cachedConfig;
}

test('password login with TOTP does not authenticate before the second factor', async (t) => {
  const { prisma, state } = createPrisma();
  const user = seedUser(state);
  const config = await startAppConfig();
  const secret = generateTotpSecret();
  seedEnabledTotp(state, { user, secret }, config);
  const { baseUrl } = await startApp(t, prisma, config);

  const { response, body, cookies } = await beginLoginChallenge(baseUrl);

  assert.equal(response.status, 200);
  assert.equal(body.status, 'totp-required');
  assert.equal(typeof body.csrfToken, 'string');
  assert.equal(cookies.has('passkey_session'), false);
  assert.equal(cookies.has('passkey_session_totp'), true);
  assert.equal(state.sessions.length, 0);
  assert.equal(eventsOfType(state, 'LOGIN_SUCCEEDED').length, 0);

  const meResponse = await fetch(`${baseUrl}/api/auth/me`, {
    headers: { Cookie: cookieHeader(cookies) },
  });
  assert.equal(meResponse.status, 401);

  const wrong = await verifyChallenge(
    baseUrl,
    cookies,
    body.csrfToken,
    '000000',
  );
  assert.equal(wrong.status, 400);
  assert.equal((await wrong.json()).error.code, 'INVALID_TOTP_CODE');

  const code = generateTotpCode(secret, Date.now());
  const success = await verifyChallenge(
    baseUrl,
    cookies,
    body.csrfToken,
    code,
  );
  const successBody = await success.json();

  assert.equal(success.status, 200);
  assert.equal(successBody.status, 'authenticated');
  assert.equal(successBody.authMethod, 'PASSWORD_TOTP');

  const successCookies = cookieMap(success);
  assert.equal(successCookies.has('passkey_session'), true);
  assert.equal(successCookies.get('passkey_session_totp'), '');
  assert.equal(state.sessions.length, 1);
  assert.equal(state.sessions[0].authMethod, 'PASSWORD_TOTP');
  assert.equal(eventsOfType(state, 'LOGIN_SUCCEEDED').length, 1);
  assert.equal(
    eventsOfType(state, 'TOTP_VERIFICATION_SUCCEEDED').length,
    1,
  );

  const me = await fetch(`${baseUrl}/api/auth/me`, {
    headers: {
      Cookie: `passkey_session=${successCookies.get('passkey_session')}`,
    },
  });
  const meBody = await me.json();
  assert.equal(me.status, 200);
  assert.equal(meBody.authMethod, 'PASSWORD_TOTP');

  const reused = await verifyChallenge(
    baseUrl,
    cookies,
    body.csrfToken,
    code,
  );
  assert.equal(reused.status, 401);
  assert.equal(
    (await reused.json()).error.code,
    'INVALID_TOTP_CHALLENGE',
  );

  const second = await beginLoginChallenge(baseUrl);
  const replay = await verifyChallenge(
    baseUrl,
    second.cookies,
    second.body.csrfToken,
    code,
  );
  assert.equal(replay.status, 400);
  assert.equal((await replay.json()).error.code, 'INVALID_TOTP_CODE');
  assert.equal(
    eventsOfType(state, 'TOTP_VERIFICATION_FAILED').some(
      (event) => event.reasonCode === 'TOTP_CODE_REPLAYED',
    ),
    true,
  );
});

test('expired and malformed challenges are rejected without a session', async (t) => {
  const { prisma, state } = createPrisma();
  const user = seedUser(state);
  const config = await startAppConfig();
  seedEnabledTotp(state, { user }, config);
  const { baseUrl } = await startApp(t, prisma, config);

  const { cookies, body } = await beginLoginChallenge(baseUrl);
  state.totpLoginChallenges[0].expiresAt = new Date(Date.now() - 1_000);

  const expired = await verifyChallenge(
    baseUrl,
    cookies,
    body.csrfToken,
    '000000',
  );
  assert.equal(expired.status, 401);
  assert.equal(
    (await expired.json()).error.code,
    'INVALID_TOTP_CHALLENGE',
  );
  assert.equal(state.sessions.length, 0);

  const malformed = await postJson(
    baseUrl,
    '/api/auth/password/totp/verify',
    { code: '000000' },
  );
  assert.equal(malformed.status, 403);

  const missing = await postJson(
    baseUrl,
    '/api/auth/password/totp/verify',
    { code: '000000' },
    {
      Cookie: `passkey_session_csrf=${body.csrfToken}`,
      'X-CSRF-Token': body.csrfToken,
    },
  );
  assert.equal(missing.status, 401);
});

test('challenge failures are bounded and rate limited', async (t) => {
  const { prisma, state } = createPrisma();
  const user = seedUser(state);
  const config = loadSecurityConfig({
    NODE_ENV: 'test',
    TOTP_MAX_VERIFICATION_ATTEMPTS: '3',
  });
  seedEnabledTotp(state, { user }, config);
  const { baseUrl } = await startApp(t, prisma, config);

  const { cookies, body } = await beginLoginChallenge(baseUrl);

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const response = await verifyChallenge(
      baseUrl,
      cookies,
      body.csrfToken,
      '000000',
    );
    assert.equal(response.status, 400);
    await response.json();
  }

  const limited = await verifyChallenge(
    baseUrl,
    cookies,
    body.csrfToken,
    '000000',
  );
  assert.equal(limited.status, 429);
  assert.equal((await limited.json()).error.code, 'TOTP_RATE_LIMITED');
  assert.equal(state.totpLoginChallenges[0].consumedAt instanceof Date, true);
  assert.equal(state.sessions.length, 0);

  const next = await beginLoginChallenge(baseUrl);

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const response = await verifyChallenge(
      baseUrl,
      next.cookies,
      next.body.csrfToken,
      '000000',
    );
    assert.equal(response.status, 400);
    await response.json();
  }

  const userLimited = await verifyChallenge(
    baseUrl,
    next.cookies,
    next.body.csrfToken,
    '000000',
  );
  assert.equal(userLimited.status, 429);
  assert.equal(
    (await userLimited.json()).error.code,
    'TOTP_RATE_LIMITED',
  );
  assert.equal(
    eventsOfType(state, 'TOTP_VERIFICATION_FAILED').some(
      (event) => event.reasonCode === 'TOTP_RATE_LIMITED',
    ),
    true,
  );
});

test('recovery codes are single use and atomically consumed', async (t) => {
  const { prisma, state } = createPrisma();
  const user = seedUser(state);
  const config = await startAppConfig();
  const secret = generateTotpSecret();
  const recoveryCodes = generateRecoveryCodes(10);
  seedEnabledTotp(
    state,
    { user, secret, recoveryCodes },
    config,
  );
  const { baseUrl } = await startApp(t, prisma, config);

  const first = await beginLoginChallenge(baseUrl);
  const used = await verifyChallenge(
    baseUrl,
    first.cookies,
    first.body.csrfToken,
    recoveryCodes[0],
  );
  assert.equal(used.status, 200);
  await used.json();
  assert.equal(
    state.totpRecoveryCodes.filter(
      (code) => code.usedAt !== null,
    ).length,
    1,
  );
  assert.equal(eventsOfType(state, 'RECOVERY_CODE_USED').length, 1);

  const second = await beginLoginChallenge(baseUrl);
  const reused = await verifyChallenge(
    baseUrl,
    second.cookies,
    second.body.csrfToken,
    recoveryCodes[0],
  );
  assert.equal(reused.status, 400);
  assert.equal((await reused.json()).error.code, 'INVALID_TOTP_CODE');

  const third = await beginLoginChallenge(baseUrl);
  const concurrent = await Promise.all([
    verifyChallenge(
      baseUrl,
      third.cookies,
      third.body.csrfToken,
      recoveryCodes[1],
    ),
    verifyChallenge(
      baseUrl,
      third.cookies,
      third.body.csrfToken,
      recoveryCodes[1],
    ),
  ]);

  const statuses = concurrent.map((response) => response.status).sort();
  assert.deepEqual(statuses, [200, 401]);
  await Promise.all(concurrent.map((response) => response.json()));
  assert.equal(state.sessions.length, 2);
  assert.equal(
    state.totpRecoveryCodes.filter(
      (code) => code.usedAt !== null,
    ).length,
    2,
  );
});

test('recovery code regeneration invalidates the previous codes', async (t) => {
  const { prisma, state } = createPrisma();
  const user = seedUser(state);
  const config = await startAppConfig();
  const secret = generateTotpSecret();
  const oldCodes = generateRecoveryCodes(10);
  const now = Date.now();
  const currentStep = Math.floor(now / 30_000);
  seedEnabledTotp(
    state,
    {
      user,
      secret,
      lastUsedStep: BigInt(currentStep - 1),
      recoveryCodes: oldCodes,
    },
    config,
  );
  seedSession(state, { user });
  const { baseUrl } = await startApp(t, prisma, config);

  const code = generateTotpCode(secret, now);
  const response = await postJson(
    baseUrl,
    '/api/auth/totp/recovery-codes/regenerate',
    { currentPassword: password, code },
    authenticatedHeaders(),
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.status, 'regenerated');
  assert.equal(body.recoveryCodes.length, 10);
  assert.equal(
    eventsOfType(state, 'RECOVERY_CODES_REGENERATED').length,
    1,
  );

  const login = await beginLoginChallenge(baseUrl);
  const oldFailure = await verifyChallenge(
    baseUrl,
    login.cookies,
    login.body.csrfToken,
    oldCodes[0],
  );
  assert.equal(oldFailure.status, 400);
  await oldFailure.json();

  const loginAgain = await beginLoginChallenge(baseUrl);
  const newSuccess = await verifyChallenge(
    baseUrl,
    loginAgain.cookies,
    loginAgain.body.csrfToken,
    body.recoveryCodes[0],
  );
  assert.equal(newSuccess.status, 200);
  await newSuccess.json();
});

test('disable requires re-authentication, a current code, CSRF, and confirmation', async (t) => {
  const { prisma, state } = createPrisma();
  const user = seedUser(state);
  const config = await startAppConfig();
  const secret = generateTotpSecret();
  const now = Date.now();
  const currentStep = Math.floor(now / 30_000);
  seedEnabledTotp(
    state,
    {
      user,
      secret,
      lastUsedStep: BigInt(currentStep - 1),
      recoveryCodes: generateRecoveryCodes(10),
    },
    config,
  );
  const currentSession = seedSession(state, { user });
  const otherOwnSession = seedSession(state, {
    user,
    token: additionalSessionToken,
  });
  const { baseUrl } = await startApp(t, prisma, config);

  const code = generateTotpCode(secret, now);
  const body = { currentPassword: password, code, confirm: true };

  const unauthenticated = await deleteJson(
    baseUrl,
    '/api/auth/totp',
    body,
  );
  assert.equal(unauthenticated.status, 401);
  await unauthenticated.json();

  const noCsrf = await deleteJson(
    baseUrl,
    '/api/auth/totp',
    body,
    { Cookie: `passkey_session=${sessionToken}` },
  );
  assert.equal(noCsrf.status, 403);
  assert.equal((await noCsrf.json()).error.code, 'CSRF_REJECTED');

  const badPassword = await deleteJson(
    baseUrl,
    '/api/auth/totp',
    { ...body, currentPassword: 'incorrect password value' },
    authenticatedHeaders(),
  );
  assert.equal(badPassword.status, 400);
  assert.equal(
    (await badPassword.json()).error.code,
    'INVALID_CURRENT_PASSWORD',
  );

  const unconfirmed = await deleteJson(
    baseUrl,
    '/api/auth/totp',
    { ...body, confirm: false },
    authenticatedHeaders(),
  );
  assert.equal(unconfirmed.status, 400);

  const badCode = await deleteJson(
    baseUrl,
    '/api/auth/totp',
    { ...body, code: '000000' },
    authenticatedHeaders(),
  );
  assert.equal(badCode.status, 400);
  assert.equal((await badCode.json()).error.code, 'INVALID_TOTP_CODE');
  assert.equal(state.totpCredentials.length, 1);

  const other = seedUser(state, {
    id: otherUserId,
    userEmail: otherEmail,
  });
  seedSession(state, {
    user: other,
    token: otherSessionToken,
  });
  const foreign = await deleteJson(
    baseUrl,
    '/api/auth/totp',
    body,
    authenticatedHeaders(otherSessionToken, otherCsrfToken),
  );
  assert.equal(foreign.status, 409);
  assert.equal(
    (await foreign.json()).error.code,
    'TOTP_NOT_ENABLED',
  );
  assert.equal(state.totpCredentials.length, 1);

  const disabled = await deleteJson(
    baseUrl,
    '/api/auth/totp',
    body,
    authenticatedHeaders(),
  );
  assert.equal(disabled.status, 200);
  assert.equal((await disabled.json()).status, 'disabled');
  assert.equal(state.totpCredentials.length, 0);
  assert.equal(state.totpRecoveryCodes.length, 0);
  assert.equal(
    state.securityEvents.filter(
      (event) =>
        event.eventType === 'TOTP_DISABLED' &&
        event.outcome === 'SUCCESS' &&
        event.reasonCode === 'USER_DISABLED_TOTP',
    ).length,
    1,
  );
  assert.equal(
    eventsOfType(state, 'TOTP_DISABLED').some(
      (event) =>
        event.outcome === 'DENIED' &&
        event.reasonCode === 'INVALID_CURRENT_PASSWORD',
    ),
    true,
  );

  assert.equal(currentSession.revokedAt, null);
  assert.ok(otherOwnSession.revokedAt instanceof Date);
  assert.equal(otherOwnSession.revocationReason, 'CREDENTIAL_CHANGED');

  const foreignSession = state.sessions.find(
    (session) => session.userId === otherUserId,
  );
  assert.equal(foreignSession.revokedAt, null);

  assert.equal(
    state.securityEvents.filter(
      (event) =>
        event.eventType === 'SESSION_REVOKED' &&
        event.sessionId === otherOwnSession.id &&
        event.reasonCode === 'TOTP_DISABLED',
    ).length,
    1,
  );
});

test('TOTP management routes require an authenticated session and a password account', async (t) => {
  const { prisma, state } = createPrisma();
  const user = seedUser(state);
  seedSession(state, { user });
  const { baseUrl } = await startApp(t, prisma);

  const status = await fetch(`${baseUrl}/api/auth/totp/status`);
  assert.equal(status.status, 401);
  await status.json();

  const enroll = await postJson(
    baseUrl,
    '/api/auth/totp/enroll',
    { currentPassword: password },
  );
  assert.equal(enroll.status, 401);
  await enroll.json();

  state.users[0].passwordHash = null;
  const passkeyOnly = await postJson(
    baseUrl,
    '/api/auth/totp/enroll',
    { currentPassword: password },
    authenticatedHeaders(),
  );
  assert.equal(passkeyOnly.status, 409);
  assert.equal(
    (await passkeyOnly.json()).error.code,
    'PASSWORD_NOT_SET',
  );
});

test('password-only accounts still authenticate without a TOTP challenge', async (t) => {
  const { prisma, state } = createPrisma();
  seedUser(state);
  const { baseUrl } = await startApp(t, prisma);

  const response = await postJson(baseUrl, '/api/auth/password/login', {
    email,
    password,
  });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.status, 'authenticated');
  assert.equal(body.authMethod, 'PASSWORD');
  assert.equal(cookieMap(response).has('passkey_session'), true);
  assert.equal(cookieMap(response).has('passkey_session_totp'), false);
  assert.equal(state.sessions.length, 1);
});
