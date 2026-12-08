import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import express from 'express';
import { createApp } from '../server/app.js';
import { ConfigurationError, loadSecurityConfig } from '../server/security/config.js';
import {
  ContentTypeError,
  HttpError,
  PayloadTooLargeError,
  ValidationError,
  createErrorHandler,
  notFoundHandler,
} from '../server/security/errors.js';
import {
  createSafeRequestLogger,
  requestId,
  requireJsonContentType,
  securityHeaders,
} from '../server/security/middleware.js';
import {
  assertPlainObject,
  normalizeEmail,
  requireBoolean,
  requireInteger,
  requireString,
} from '../server/security/validation.js';

const TOTP_TEST_KEYS = Object.freeze({
  TOTP_ENCRYPTION_KEY: 'NoKYDcLBs699hdROYbKCni_yse1WalFcD428vdEJazI',
  TOTP_RECOVERY_PEPPER: 'DvqRbAeTHeJOsZPq9TZc-JVLh5lwT-cf9x3gOZ3VI_0',
});

function configEnv(nodeEnv, overrides = {}) {
  return {
    NODE_ENV: nodeEnv,
    ...(nodeEnv === 'test' ? {} : TOTP_TEST_KEYS),
    ...overrides,
  };
}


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

async function listen(t, app) {
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');

  t.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  });

  const address = server.address();
  return `http://127.0.0.1:${address.port}`;
}

async function startFactoryApp(t, options = {}) {
  return listen(t, createApp(
    options.config || loadSecurityConfig({ NODE_ENV: 'test' }),
    {
      logger: options.logger || console,
      prisma: options.prisma ?? {},
    },
  ));
}

async function startTestApp(t, { config = loadSecurityConfig({ NODE_ENV: 'test' }), logger = console } = {}) {
  const app = express();

  app.disable('x-powered-by');
  app.use(requestId);
  app.use(createSafeRequestLogger(logger));
  app.use(securityHeaders(config));
  app.use(requireJsonContentType);
  app.use(express.json({ limit: config.requestBodyLimitBytes }));

  app.post('/api/_test/validation', (request, response) => {
    const body = assertPlainObject(request.body);
    const email = normalizeEmail(body.email);
    requireString(body.displayName, { maxLength: 80 });
    response.status(200).json({ email });
  });

  app.get('/api/_test/users/:id', (_request, response) => {
    response.status(200).json({ ok: true });
  });

  const tenantRouter = express.Router();
  tenantRouter.get('/resource', (_request, response) => {
    response.status(200).json({ ok: true });
  });
  app.use('/api/_test/tenants/:tenantId', tenantRouter);

  app.get('/api/_test/unexpected', () => {
    throw new Error('internal-secret-sentinel');
  });

  app.use(notFoundHandler);
  app.use(createErrorHandler({ logger }));

  return listen(t, app);
}

function assertErrorBody(body, statusCode, code, requestId) {
  assert.equal(body.error.code, code);
  assert.equal(typeof body.error.message, 'string');
  assert.equal(body.error.requestId, requestId);
  assert.deepEqual(Object.keys(body), ['error']);
  assert.deepEqual(Object.keys(body.error).sort(), ['code', 'message', 'requestId']);
}

test('security configuration has safe development defaults', () => {
  const config = loadSecurityConfig(configEnv('development'));

  assert.equal(config.nodeEnv, 'development');
  assert.equal(config.isProduction, false);
  assert.equal(config.isDevelopment, true);
  assert.equal(config.isTest, false);
  assert.equal(config.requestBodyLimitBytes, 16_384);
  assert.deepEqual(config.cookie, {
    name: 'passkey_session',
    httpOnly: true,
    sameSite: 'strict',
    secure: false,
    maxAgeMs: 28_800_000,
  });
  assert.equal(config.headers.enableHsts, false);
  assert.equal(Object.isFrozen(config), true);
  assert.equal(Object.isFrozen(config.cookie), true);
});

test('security configuration accepts bounded custom production values', () => {
  const config = loadSecurityConfig(configEnv('production', {
    WEBAUTHN_RP_ID: 'auth.example.com',
    WEBAUTHN_ORIGIN: 'https://auth.example.com',
    SESSION_COOKIE_NAME: 'research_session',
    SESSION_COOKIE_SAME_SITE: 'None',
    SESSION_COOKIE_MAX_AGE_MS: '3600000',
    REQUEST_BODY_LIMIT_BYTES: '32768',
  }));

  assert.equal(config.isProduction, true);
  assert.equal(config.cookie.name, 'research_session');
  assert.equal(config.cookie.sameSite, 'none');
  assert.equal(config.cookie.secure, true);
  assert.equal(config.cookie.maxAgeMs, 3_600_000);
  assert.equal(config.requestBodyLimitBytes, 32_768);
  assert.equal(config.headers.enableHsts, true);
});

test('security configuration rejects invalid and out-of-range values', () => {
  const invalidEnvironments = [
    { NODE_ENV: 'staging' },
    { SESSION_COOKIE_NAME: 'bad;name' },
    { SESSION_COOKIE_SAME_SITE: 'invalid' },
    { NODE_ENV: 'development', SESSION_COOKIE_SAME_SITE: 'none' },
    { SESSION_COOKIE_MAX_AGE_MS: '59999' },
    { SESSION_COOKIE_MAX_AGE_MS: '86400001' },
    { SESSION_COOKIE_MAX_AGE_MS: '1.5' },
    { SESSION_COOKIE_MAX_AGE_MS: '-1' },
    { REQUEST_BODY_LIMIT_BYTES: '1023' },
    { REQUEST_BODY_LIMIT_BYTES: '1048577' },
    { REQUEST_BODY_LIMIT_BYTES: 'not-a-number' },
  ];

  for (const env of invalidEnvironments) {
    assert.throws(
      () => loadSecurityConfig({ ...TOTP_TEST_KEYS, ...env }),
      ConfigurationError,
    );
  }
});

test('string validation trims values and rejects unsafe input', () => {
  assert.equal(requireString('  researcher  '), 'researcher');
  assert.equal(requireString('   ', { allowEmpty: true }), '');
  assert.equal(requireString('x'.repeat(10), { maxLength: 10 }), 'x'.repeat(10));
  assert.throws(() => requireString(''), ValidationError);
  assert.throws(() => requireString('   '), ValidationError);
  assert.throws(() => requireString(42), ValidationError);
  assert.throws(() => requireString('x'.repeat(11), { maxLength: 10 }), ValidationError);
  assert.throws(() => requireString('line\nbreak'), ValidationError);
  assert.throws(() => requireString('null\u0000byte'), ValidationError);
});

test('boolean, integer, and plain-object validation reject invalid types', () => {
  assert.equal(requireBoolean(false), false);
  assert.equal(requireBoolean(true), true);
  assert.equal(requireInteger(0, { minimum: 0, maximum: 10 }), 0);
  assert.equal(requireInteger(10, { minimum: 0, maximum: 10 }), 10);

  assert.throws(() => requireBoolean('true'), ValidationError);
  assert.throws(() => requireInteger(1.5), ValidationError);
  assert.throws(() => requireInteger(-1, { minimum: 0 }), ValidationError);
  assert.throws(() => requireInteger(11, { minimum: 0, maximum: 10 }), ValidationError);
  assert.throws(() => requireInteger(Number.MAX_SAFE_INTEGER + 1), ValidationError);
  assert.throws(() => assertPlainObject(null), ValidationError);
  assert.throws(() => assertPlainObject([]), ValidationError);
  assert.throws(() => assertPlainObject('value'), ValidationError);
  assert.throws(() => assertPlainObject(new Date()), ValidationError);

  const value = { email: 'researcher@example.com' };
  assert.equal(assertPlainObject(value), value);
  assert.equal(assertPlainObject(Object.create(null)).email, undefined);
});

test('email validation normalizes valid addresses and rejects invalid ones', () => {
  assert.equal(normalizeEmail('  Researcher@Example.COM  '), 'researcher@example.com');
  assert.equal(normalizeEmail('first.last+research@example.co.uk'), 'first.last+research@example.co.uk');

  const invalidEmails = [
    '',
    'missing-at.example.com',
    '@example.com',
    'researcher@',
    'researcher@localhost',
    'researcher@-example.com',
    'researcher@example-.com',
    'researcher@example..com',
    'researcher name@example.com',
    'researcher@example.com\n',
    `${'a'.repeat(65)}@example.com`,
  ];

  for (const email of invalidEmails) {
    assert.throws(() => normalizeEmail(email), ValidationError);
  }
});

test('health endpoint preserves its response and sets API security headers', async (t) => {
  const baseUrl = await startFactoryApp(t);
  const response = await fetch(`${baseUrl}/api/health`);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: 'ok' });
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(response.headers.get('x-frame-options'), 'DENY');
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(response.headers.get('cross-origin-opener-policy'), 'same-origin');
  assert.equal(response.headers.get('cross-origin-resource-policy'), 'same-origin');
  assert.equal(response.headers.get('permissions-policy'), 'camera=(), microphone=(), geolocation=()');
  assert.equal(response.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('strict-transport-security'), null);
  assert.equal(response.headers.get('x-powered-by'), null);
  assert.equal(response.headers.get('set-cookie'), null);
  assert.match(response.headers.get('x-request-id'), /^[A-Za-z0-9_-]{8,64}$/);
});

test('production API adds HSTS without changing health behavior', async (t) => {
  const config = loadSecurityConfig(configEnv('production', {
    WEBAUTHN_RP_ID: 'auth.example.com',
    WEBAUTHN_ORIGIN: 'https://auth.example.com',
  }));
  const baseUrl = await startFactoryApp(t, { config });
  const response = await fetch(`${baseUrl}/api/health`);

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: 'ok' });
  assert.equal(response.headers.get('strict-transport-security'), 'max-age=31536000');
});

test('valid request IDs are preserved and invalid IDs are replaced', async (t) => {
  const baseUrl = await startTestApp(t);
  const suppliedId = 'request_123456';
  const preserved = await fetch(`${baseUrl}/api/health`, {
    headers: { 'X-Request-Id': suppliedId },
  });
  await preserved.json();

  assert.equal(preserved.headers.get('x-request-id'), suppliedId);

  const replaced = await fetch(`${baseUrl}/api/health`, {
    headers: { 'X-Request-Id': 'short' },
  });
  await replaced.json();

  const replacement = replaced.headers.get('x-request-id');
  assert.notEqual(replacement, 'short');
  assert.match(replacement, /^[A-Za-z0-9_-]{8,64}$/);
});

test('JSON content-type validation rejects non-JSON bodies', async (t) => {
  const baseUrl = await startTestApp(t);
  const requestId = 'request_123456';
  const response = await fetch(`${baseUrl}/api/_test/validation`, {
    method: 'POST',
    headers: {
      'Content-Type': 'text/plain',
      'X-Request-Id': requestId,
    },
    body: '{"email":"researcher@example.com","displayName":"Researcher"}',
  });
  const body = await response.json();

  assert.equal(response.status, 415);
  assertErrorBody(body, 415, 'UNSUPPORTED_MEDIA_TYPE', requestId);
});

test('JSON content-type validation also applies to DELETE bodies', async (t) => {
  const baseUrl = await startTestApp(t);
  const requestId = 'request_123456';
  const response = await fetch(`${baseUrl}/api/_test/validation`, {
    method: 'DELETE',
    headers: {
      'Content-Type': 'text/plain',
      'X-Request-Id': requestId,
    },
    body: '{"email":"researcher@example.com"}',
  });
  const body = await response.json();

  assert.equal(response.status, 415);
  assertErrorBody(body, 415, 'UNSUPPORTED_MEDIA_TYPE', requestId);
});

test('malformed JSON returns a sanitized 400 response', async (t) => {
  const baseUrl = await startTestApp(t);
  const requestId = 'request_123456';
  const response = await fetch(`${baseUrl}/api/_test/validation`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Request-Id': requestId,
    },
    body: '{',
  });
  const body = await response.json();

  assert.equal(response.status, 400);
  assertErrorBody(body, 400, 'INVALID_JSON', requestId);
});

test('oversized JSON bodies return a sanitized 413 response', async (t) => {
  const config = loadSecurityConfig({
    NODE_ENV: 'test',
    REQUEST_BODY_LIMIT_BYTES: '1024',
  });
  const baseUrl = await startTestApp(t, { config });
  const requestId = 'request_123456';
  const response = await fetch(`${baseUrl}/api/_test/validation`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Request-Id': requestId,
    },
    body: JSON.stringify({
      email: 'researcher@example.com',
      displayName: 'x'.repeat(2_048),
    }),
  });
  const body = await response.json();

  assert.equal(response.status, 413);
  assertErrorBody(body, 413, 'PAYLOAD_TOO_LARGE', requestId);
});

test('valid JSON reaches reusable validation and normalizes email', async (t) => {
  const baseUrl = await startTestApp(t);
  const response = await fetch(`${baseUrl}/api/_test/validation`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: '  Researcher@Example.COM  ',
      displayName: '  Researcher  ',
    }),
  });

  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { email: 'researcher@example.com' });
});

test('validation failures return a consistent 400 error envelope', async (t) => {
  const baseUrl = await startTestApp(t);
  const requestId = 'request_123456';
  const response = await fetch(`${baseUrl}/api/_test/validation`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Request-Id': requestId,
    },
    body: JSON.stringify({
      email: 'invalid-email',
      displayName: 'Researcher',
    }),
  });
  const body = await response.json();

  assert.equal(response.status, 400);
  assertErrorBody(body, 400, 'VALIDATION_ERROR', requestId);
});

test('unexpected errors return no internal details and are safely logged', async (t) => {
  const { logger, entries } = createCaptureLogger();
  const baseUrl = await startTestApp(t, { logger });
  const requestId = 'request_123456';
  const response = await fetch(`${baseUrl}/api/_test/unexpected`, {
    headers: { 'X-Request-Id': requestId },
  });
  const body = await response.json();
  const responseText = JSON.stringify(body);
  const logsText = JSON.stringify(entries);

  assert.equal(response.status, 500);
  assertErrorBody(body, 500, 'INTERNAL_ERROR', requestId);
  assert.equal(responseText.includes('internal-secret-sentinel'), false);
  assert.equal(responseText.includes('stack'), false);
  assert.equal(logsText.includes('internal-secret-sentinel'), false);
  assert.equal(entries.error.length, 1);
  assert.deepEqual(entries.error[0], {
    event: 'request_error',
    requestId,
    code: 'INTERNAL_ERROR',
    status: 500,
  });
});

test('unknown routes return a consistent 404 error envelope', async (t) => {
  const { logger, entries } = createCaptureLogger();
  const baseUrl = await startFactoryApp(t, { logger });
  const requestId = 'request_123456';
  const response = await fetch(`${baseUrl}/api/missing`, {
    headers: { 'X-Request-Id': requestId },
  });
  const body = await response.json();

  assert.equal(response.status, 404);
  assertErrorBody(body, 404, 'NOT_FOUND', requestId);
  assert.deepEqual(entries.error, [{
    event: 'request_error',
    requestId,
    code: 'NOT_FOUND',
    status: 404,
  }]);
});

test('request logs exclude bodies, query strings, credentials, and client metadata', async (t) => {
  const { logger, entries } = createCaptureLogger();
  const baseUrl = await startTestApp(t, { logger });
  const requestId = 'request_123456';

  await fetch(`${baseUrl}/api/_test/users/42?access_token=query-secret-sentinel`, {
    headers: {
      Authorization: 'Bearer authorization-secret-sentinel',
      Cookie: 'session=cookie-secret-sentinel',
      'User-Agent': 'user-agent-sentinel',
      'X-Forwarded-For': '192.0.2.42',
      'X-Request-Id': requestId,
    },
  }).then((response) => response.json());

  await fetch(`${baseUrl}/api/_test/validation`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer authorization-secret-sentinel',
      'X-Request-Id': requestId,
    },
    body: JSON.stringify({
      email: 'researcher@example.com',
      displayName: 'body-secret-sentinel',
    }),
  }).then((response) => response.json());

  await fetch(`${baseUrl}/api/_test/tenants/tenant-secret-sentinel/resource`, {
    headers: { 'X-Request-Id': requestId },
  }).then((response) => response.json());

  const logsText = JSON.stringify(entries.log);
  assert.equal(logsText.includes('query-secret-sentinel'), false);
  assert.equal(logsText.includes('authorization-secret-sentinel'), false);
  assert.equal(logsText.includes('cookie-secret-sentinel'), false);
  assert.equal(logsText.includes('user-agent-sentinel'), false);
  assert.equal(logsText.includes('192.0.2.42'), false);
  assert.equal(logsText.includes('body-secret-sentinel'), false);
  assert.equal(logsText.includes('tenant-secret-sentinel'), false);
  assert.equal(logsText.includes('researcher@example.com'), false);
  assert.equal(entries.log.length, 3);
  assert.deepEqual(entries.log[0], {
    event: 'request_complete',
    requestId,
    method: 'GET',
    route: '/api/_test/users/:id',
    status: 200,
    durationMs: entries.log[0].durationMs,
  });
  assert.equal(entries.log[1].route, '/api/_test/validation');
  assert.equal(entries.log[1].status, 200);
  assert.equal(typeof entries.log[1].durationMs, 'number');
  assert.equal(entries.log[2].route, '/resource');
  assert.equal(entries.log[2].status, 200);
});

test('error middleware passes through errors after headers are sent', () => {
  const originalError = new Error('already-started-sentinel');
  const request = { requestId: 'request_123456' };
  const response = {
    headersSent: true,
    status() {
      assert.fail('Headers-sent responses must not be rewritten');
    },
    json() {
      assert.fail('Headers-sent responses must not be rewritten');
    },
  };
  const logger = {
    log() {},
    error() {
      assert.fail('Headers-sent errors must be delegated');
    },
  };
  let forwarded;

  createErrorHandler({ logger })(originalError, request, response, (error) => {
    forwarded = error;
  });

  assert.equal(forwarded, originalError);
});

test('HTTP error classes expose stable public error metadata', () => {
  const error = new HttpError(409, 'CONFLICT', 'Conflict');

  assert.equal(error.statusCode, 409);
  assert.equal(error.code, 'CONFLICT');
  assert.equal(error.message, 'Conflict');
  assert.equal(new ValidationError().statusCode, 400);
  assert.equal(new ContentTypeError().statusCode, 415);
  assert.equal(new PayloadTooLargeError().statusCode, 413);
});
