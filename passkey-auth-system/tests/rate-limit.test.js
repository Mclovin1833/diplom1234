import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';

import { createApp } from '../server/app.js';
import { loadSecurityConfig } from '../server/security/config.js';
import {
  createRateLimitMiddleware,
  createRequestRateLimiter,
} from '../server/security/request-rate-limit.js';

const requestId = 'rate_limit_test';
const userId = '8d2f53c4-8a0e-4f45-9d49-f8a3f85e64c1';
const ceremonyId = '11111111-1111-4111-8111-111111111111';
const windowMs = 60_000;

function createCaptureLogger() {
  const entries = [];

  return {
    entries,
    logger: {
      log(value) {
        entries.push(JSON.parse(value));
      },
      error(value) {
        entries.push(JSON.parse(value));
      },
    },
  };
}

function createPrismaMock() {
  const calls = {
    userCreate: 0,
    userFindUnique: 0,
    securityEventCreate: 0,
    challengeCreate: 0,
  };

  const prisma = {
    user: {
      async create(args) {
        calls.userCreate += 1;
        return {
          id: userId,
          email: args.data.email,
          status: 'ACTIVE',
          createdAt: new Date('2026-12-01T00:00:00.000Z'),
        };
      },
      async findUnique() {
        calls.userFindUnique += 1;
        return null;
      },
    },
    securityEvent: {
      async create() {
        calls.securityEventCreate += 1;
      },
    },
    passkeyAuthenticationChallenge: {
      async create() {
        calls.challengeCreate += 1;
        return { id: ceremonyId };
      },
    },
    async $transaction(callback) {
      return callback(prisma);
    },
  };

  return { prisma, calls };
}

async function startApp(t, { prisma, logger, rateLimits }) {
  const app = createApp(loadSecurityConfig({ NODE_ENV: 'test' }), {
    logger,
    prisma,
    rateLimits,
  });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');

  t.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  });

  return `http://127.0.0.1:${server.address().port}`;
}

function postJson(baseUrl, path, body) {
  return fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-Request-Id': requestId,
    },
    body: JSON.stringify(body),
  });
}

function assertRateLimited(response, body) {
  assert.equal(response.status, 429);
  assert.match(response.headers.get('retry-after') ?? '', /^[1-9]\d*$/);
  assert.deepEqual(Object.keys(body).sort(), ['error']);
  assert.deepEqual(Object.keys(body.error).sort(), ['code', 'message', 'requestId']);
  assert.equal(body.error.code, 'RATE_LIMITED');
  assert.equal(body.error.message, 'Too many requests. Try again later');
  assert.equal(body.error.requestId, requestId);
}

test('request limiter enforces a fixed window per key', () => {
  let now = 1_000_000;
  const limiter = createRequestRateLimiter({ max: 2, windowMs: 1_000 });

  assert.equal(limiter.check('key', now).limited, false);
  limiter.record('key', now);
  limiter.record('key', now);
  assert.equal(limiter.check('key', now).limited, true);

  now += 1_000;
  assert.equal(limiter.check('key', now).limited, false);
});

test('middleware blocks an IP that varies identifiers', () => {
  const limiter = createRequestRateLimiter({ max: 2, windowMs });
  const middleware = createRateLimitMiddleware(limiter, {
    keysForRequest: (request) => [[request.ip], [request.body.email]],
  });

  function run(ip, email) {
    let status = 200;

    middleware(
      { ip, body: { email } },
      { setHeader() {} },
      (error) => {
        status = error === undefined ? 200 : error.statusCode;
      },
    );

    return status;
  }

  assert.equal(run('203.0.113.10', 'one@example.com'), 200);
  assert.equal(run('203.0.113.10', 'two@example.com'), 200);
  assert.equal(run('203.0.113.10', 'three@example.com'), 429);
});

test('middleware blocks an identifier used from new IP addresses', () => {
  const limiter = createRequestRateLimiter({ max: 2, windowMs });
  const middleware = createRateLimitMiddleware(limiter, {
    keysForRequest: (request) => [[request.ip], [request.body.email]],
  });

  function run(ip, email) {
    let status = 200;

    middleware(
      { ip, body: { email } },
      { setHeader() {} },
      (error) => {
        status = error === undefined ? 200 : error.statusCode;
      },
    );

    return status;
  }

  assert.equal(run('203.0.113.11', 'shared@example.com'), 200);
  assert.equal(run('203.0.113.12', 'shared@example.com'), 200);
  assert.equal(run('203.0.113.13', 'shared@example.com'), 429);
});

test('registration requests are limited per address and per email', async (t) => {
  const { prisma, calls } = createPrismaMock();
  const { logger } = createCaptureLogger();
  const baseUrl = await startApp(t, {
    prisma,
    logger,
    rateLimits: { registrationMax: 2, windowMs },
  });

  const statuses = [];

  for (const email of ['a@example.com', 'b@example.com', 'c@example.com']) {
    const response = await postJson(baseUrl, '/api/auth/register', {
      email,
    });
    statuses.push(response.status);

    if (response.status === 429) {
      const body = await response.json();
      assertRateLimited(response, body);
      assert.equal(JSON.stringify(body).includes(email), false);
    }
  }

  assert.deepEqual(statuses, [202, 202, 429]);
  assert.equal(calls.userCreate, 2);
});

test('enrollment link requests are rate limited without account leakage', async (t) => {
  const { prisma, calls } = createPrismaMock();
  const { logger } = createCaptureLogger();
  const baseUrl = await startApp(t, {
    prisma,
    logger,
    rateLimits: { enrollmentMax: 2, windowMs },
  });

  const statuses = [];

  for (const email of ['a@example.com', 'b@example.com', 'c@example.com']) {
    const response = await postJson(
      baseUrl,
      '/api/auth/passkey/enrollment-links',
      { email },
    );
    statuses.push(response.status);

    if (response.status === 429) {
      const body = await response.json();
      assertRateLimited(response, body);
      assert.equal(JSON.stringify(body).includes(email), false);
    }
  }

  assert.deepEqual(statuses, [202, 202, 429]);
  assert.equal(calls.userFindUnique, 2);
});

test('passkey option requests are limited per client address', async (t) => {
  const { prisma, calls } = createPrismaMock();
  const { logger } = createCaptureLogger();
  const baseUrl = await startApp(t, {
    prisma,
    logger,
    rateLimits: { passkeyCeremonyMax: 2, windowMs },
  });

  const statuses = [];

  for (let index = 0; index < 3; index += 1) {
    const response = await postJson(
      baseUrl,
      '/api/auth/passkey/login/options',
      {},
    );
    statuses.push(response.status);

    if (response.status === 429) {
      assertRateLimited(response, await response.json());
    }
  }

  assert.deepEqual(statuses, [200, 200, 429]);
  assert.equal(calls.challengeCreate, 2);
});

test('TOTP verification requests are limited per client address', async (t) => {
  const { prisma, calls } = createPrismaMock();
  const { logger } = createCaptureLogger();
  const baseUrl = await startApp(t, {
    prisma,
    logger,
    rateLimits: { totpVerifyMax: 2, windowMs },
  });

  const statuses = [];

  for (let index = 0; index < 3; index += 1) {
    const response = await postJson(
      baseUrl,
      '/api/auth/password/totp/verify',
      {},
    );
    statuses.push(response.status);

    if (response.status === 429) {
      assertRateLimited(response, await response.json());
    }
  }

  assert.equal(statuses[0] === 429, false);
  assert.equal(statuses[1] === 429, false);
  assert.equal(statuses[2], 429);
  assert.ok(calls.securityEventCreate >= 2);
});

test('rate limit responses never include a submitted email address', async (t) => {
  const { prisma } = createPrismaMock();
  const { logger } = createCaptureLogger();
  const baseUrl = await startApp(t, {
    prisma,
    logger,
    rateLimits: { registrationMax: 1, windowMs },
  });

  const first = await postJson(baseUrl, '/api/auth/register', {
    email: 'private-first@example.com',
  });
  assert.equal(first.status, 202);

  const second = await postJson(baseUrl, '/api/auth/register', {
    email: 'private-second@example.com',
  });
  const body = await second.json();

  assertRateLimited(second, body);
  assert.equal(JSON.stringify(body).includes('private-second@example.com'), false);
});
