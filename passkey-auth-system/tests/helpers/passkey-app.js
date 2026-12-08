import assert from 'node:assert/strict';
import { once } from 'node:events';
import { deserialize, serialize } from 'node:v8';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { createApp } from '../../server/app.js';
import { loadSecurityConfig } from '../../server/security/config.js';

export const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
export const grantId = '0d893b4e-83f4-4f72-8a4e-8f7eb858f30a';
export const ceremonyId = '619cd7e8-8108-4e2a-b8b4-8f7c2d4f58d1';
export const enrollmentToken = 'A'.repeat(43);
export const requestId = 'passkey_test_123';

export function createCaptureLogger() {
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

export async function startPasskeyApp(t, options = {}) {
  const now = Date.now();
  const user = options.user === undefined ? {
    id: userId,
    email: 'researcher@example.com',
    displayName: 'Researcher',
    status: 'ACTIVE',
    deletedAt: null,
    passkeys: options.passkeys ?? [],
  } : options.user;
  const state = {
    user,
    grant: options.grant === undefined ? {
      id: grantId,
      userId,
      tokenHash: Buffer.alloc(32, 1),
      createdAt: new Date(now - 1_000),
      expiresAt: new Date(now + 600_000),
      consumedAt: null,
      user,
    } : options.grant,
    challenge: options.challenge === undefined ? {
      id: ceremonyId,
      userId,
      challenge: options.challengeBytes ?? Buffer.alloc(32, 2),
      createdAt: new Date(now - 1_000),
      expiresAt: new Date(now + 120_000),
      consumedAt: null,
      user: { id: userId, status: 'ACTIVE', deletedAt: null },
    } : options.challenge,
  };
  const calls = {
    userFind: [],
    grantFind: [],
    grantCreate: [],
    grantClaim: [],
    challengeFind: [],
    challengeCreate: [],
    challengeClaim: [],
    userLock: [],
    credentialCreate: [],
    securityEvents: [],
    options: [],
    verify: [],
    mail: [],
    order: [],
  };
  const prisma = {
    user: {
      async findUnique(args) {
        calls.userFind.push(args);
        return state.user;
      },
      async findFirst(args) {
        calls.userFind.push(args);
        return state.user;
      },
    },
    passkeyEnrollmentGrant: {
      async findUnique(args) {
        calls.grantFind.push(args);

        if (options.grantFindError) {
          throw options.grantFindError;
        }

        return state.grant === null ? null : deserialize(serialize(state.grant));
      },
      async create(args) {
        calls.grantCreate.push(args);
        return { id: grantId, ...args.data };
      },
    },
    passkeyRegistrationChallenge: {
      async findUnique(args) {
        calls.challengeFind.push(args);

        if (options.challengeFindError) {
          throw options.challengeFindError;
        }

        return state.challenge === null ? null : deserialize(serialize(state.challenge));
      },
      async create(args) {
        calls.challengeCreate.push(args);
        state.challenge = { id: ceremonyId, consumedAt: null, ...args.data };
        calls.order.push('challenge_create');
        return { id: ceremonyId };
      },
    },
    securityEvent: {
      async create(args) {
        calls.securityEvents.push(args);
        return { id: '00000000-0000-4000-8000-000000000000' };
      },
    },
    passkeyCredential: {
      async create(args) {
        calls.credentialCreate.push(args);
        calls.order.push('credential_create');

        if (options.credentialCreateError) {
          throw options.credentialCreateError;
        }

        return { id: 'credential-record-id', ...args.data };
      },
    },
    async $queryRaw(strings, ...values) {
      const sql = strings.join('?');
      const claimTime = options.databaseNow ?? new Date();

      if (sql.includes('UPDATE "passkey_enrollment_grants"')) {
        calls.grantClaim.push({ sql, values });
        const grant = state.grant;
        const eligible = grant !== null &&
          grant.id === values[0] &&
          grant.consumedAt === null &&
          grant.expiresAt.getTime() > claimTime.getTime() &&
          grant.user.status === 'ACTIVE' &&
          grant.user.deletedAt === null;

        if (!eligible) {
          return [];
        }

        grant.consumedAt = new Date(Math.min(claimTime.getTime(), grant.expiresAt.getTime()));
        calls.order.push('grant_claim');
        return [{ id: grant.id }];
      }

      if (sql.includes('UPDATE "passkey_registration_challenges"')) {
        calls.challengeClaim.push({ sql, values });
        const challenge = state.challenge;
        const eligible = challenge !== null &&
          challenge.id === values[0] &&
          challenge.consumedAt === null &&
          challenge.expiresAt.getTime() > claimTime.getTime() &&
          challenge.user.status === 'ACTIVE' &&
          challenge.user.deletedAt === null;

        if (!eligible) {
          return [];
        }

        challenge.consumedAt = new Date(Math.min(claimTime.getTime(), challenge.expiresAt.getTime()));
        calls.order.push('challenge_claim');
        return [{ id: challenge.id }];
      }

      if (sql.includes('SELECT "id"') && sql.includes('FOR UPDATE')) {
        calls.userLock.push({ sql, values });
        const user = state.user;
        const eligible = user !== null &&
          user.id === values[0] &&
          user.status === 'ACTIVE' &&
          user.deletedAt === null;

        if (!eligible) {
          return [];
        }

        calls.order.push('user_lock');
        return [{ id: user.id }];
      }

      throw new Error('Unsupported raw query in passkey test harness.');
    },
    async $transaction(callback) {
      return callback(prisma);
    },
  };
  const mailer = options.mailer ?? {
    async sendEnrollmentLink(args) {
      calls.mail.push(args);

      if (options.mailError) {
        throw options.mailError;
      }
    },
  };
  const webauthn = {
    async generateRegistrationOptions(args) {
      calls.options.push(args);
      calls.order.push('options');
      return generateRegistrationOptions(args);
    },
    async verifyRegistrationResponse(args) {
      calls.verify.push(args);
      calls.order.push('verify');
      return options.verifyRegistrationResponse
        ? options.verifyRegistrationResponse(args)
        : verifyRegistrationResponse(args);
    },
  };
  const { logger, entries } = createCaptureLogger();
  const config = options.config ?? loadSecurityConfig({ NODE_ENV: 'test' });
  const app = createApp(config, { logger, prisma, mailer, webauthn });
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
    state,
    calls,
    entries,
    config,
  };
}

export async function post(baseUrl, path, body) {
  return fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Request-Id': requestId,
    },
    body: JSON.stringify(body),
  });
}

export function assertError(response, body, statusCode, code) {
  assert.equal(response.status, statusCode);
  assert.deepEqual(Object.keys(body), ['error']);
  assert.equal(body.error.code, code);
  assert.equal(body.error.requestId, requestId);
  assert.equal(typeof body.error.message, 'string');
  assert.equal(response.headers.get('set-cookie'), null);
}
