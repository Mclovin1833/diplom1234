import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  assertError,
  enrollmentToken,
  grantId,
  post,
  startPasskeyApp,
  userId,
} from './helpers/passkey-app.js';

const optionsPath = '/api/auth/passkey/registration/options';
const enrollmentPath = '/api/auth/passkey/enrollment-links';
const genericMessage = 'If an eligible account exists, an enrollment link has been sent.';

test('enrollment link validation rejects missing, malformed, and unexpected input', async (t) => {
  const { baseUrl, calls } = await startPasskeyApp(t);
  const invalidBodies = [
    {},
    { email: '' },
    { email: 'not-an-email' },
    { email: 'user@example.com', userId: 'client-controlled' },
    [],
    null,
  ];

  for (const body of invalidBodies) {
    const response = await post(baseUrl, enrollmentPath, body);
    const responseBody = await response.json();
    assertError(response, responseBody, 400, 'VALIDATION_ERROR');
  }

  assert.equal(calls.userFind.length, 0);
  assert.equal(calls.grantCreate.length, 0);
  assert.equal(calls.mail.length, 0);
});

test('unknown and eligible accounts receive the same generic 202 response', async (t) => {
  const unknown = await startPasskeyApp(t, { user: null });
  const unknownResponse = await post(unknown.baseUrl, enrollmentPath, {
    email: 'unknown@example.com',
  });
  const unknownBody = await unknownResponse.json();

  assert.equal(unknownResponse.status, 202);
  assert.deepEqual(unknownBody, { message: genericMessage });
  assert.equal(unknown.calls.grantCreate.length, 0);
  assert.equal(unknown.calls.mail.length, 0);

  const eligible = await startPasskeyApp(t);
  const eligibleResponse = await post(eligible.baseUrl, enrollmentPath, {
    email: '  Researcher@Example.COM  ',
  });
  const eligibleBody = await eligibleResponse.json();

  assert.equal(eligibleResponse.status, 202);
  assert.deepEqual(eligibleBody, unknownBody);
  assert.deepEqual(eligible.calls.userFind[0].where, { email: 'researcher@example.com' });
  assert.equal(eligible.calls.grantCreate.length, 1);
  assert.equal(eligible.calls.mail.length, 1);
});

test('enrollment grants store only a SHA-256 hash and email a fragment token', async (t) => {
  const { baseUrl, calls, entries } = await startPasskeyApp(t);
  const response = await post(baseUrl, enrollmentPath, { email: 'researcher@example.com' });
  const responseBody = await response.json();
  const responseText = JSON.stringify(responseBody);
  const enrollmentUrl = new URL(calls.mail[0].enrollmentUrl);
  const token = enrollmentUrl.hash.slice('#token='.length);
  const tokenHash = createHash('sha256').update(token, 'utf8').digest();
  const grantData = calls.grantCreate[0].data;

  assert.equal(response.status, 202);
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(enrollmentUrl.pathname, '/register-passkey');
  assert.equal(enrollmentUrl.search, '');
  assert.equal(enrollmentUrl.hash.startsWith('#token='), true);
  assert.deepEqual(grantData.userId, userId);
  assert.deepEqual(grantData.tokenHash, tokenHash);
  assert.equal(grantData.tokenHash.length, 32);
  assert.equal(grantData.expiresAt.getTime() - Date.now() > 590_000, true);
  assert.equal(grantData.expiresAt.getTime() - Date.now() <= 600_000, true);
  assert.equal(responseText.includes(token), false);
  assert.equal(JSON.stringify(entries).includes(token), false);
  assert.deepEqual(Object.keys(grantData).sort(), ['expiresAt', 'tokenHash', 'userId']);
});

test('disabled and deleted accounts never receive a grant or email', async (t) => {
  const { baseUrl, state, calls, entries } = await startPasskeyApp(t);

  state.user.status = 'DISABLED';
  let response = await post(baseUrl, enrollmentPath, { email: 'researcher@example.com' });
  assert.equal(response.status, 202);
  assert.deepEqual(await response.json(), { message: genericMessage });

  state.user.status = 'ACTIVE';
  state.user.deletedAt = new Date();
  response = await post(baseUrl, enrollmentPath, { email: 'researcher@example.com' });
  assert.equal(response.status, 202);
  assert.deepEqual(await response.json(), { message: genericMessage });

  assert.equal(calls.grantCreate.length, 0);
  assert.equal(calls.mail.length, 0);

  assert.deepEqual(entries.error, [
    { event: 'enrollment_user_ineligible', requestId: 'passkey_test_123' },
    { event: 'enrollment_user_ineligible', requestId: 'passkey_test_123' },
  ]);
  assert.equal(JSON.stringify(entries).includes('userFound'), false);
  assert.equal(JSON.stringify(entries).includes('userStatus'), false);
  assert.equal(JSON.stringify(entries).includes('userDeleted'), false);
});

test('email delivery failure remains generic and does not leak SMTP details', async (t) => {
  const smtpSecret = 'smtp-connection-secret-sentinel';
  const { baseUrl, entries } = await startPasskeyApp(t, {
    mailError: new Error(smtpSecret),
  });
  const response = await post(baseUrl, enrollmentPath, { email: 'researcher@example.com' });
  const body = await response.json();

  assert.equal(response.status, 202);
  assert.deepEqual(body, { message: genericMessage });
  assert.equal(JSON.stringify(body).includes(smtpSecret), false);
  assert.equal(JSON.stringify(entries).includes(smtpSecret), false);
  assert.deepEqual(entries.error, [{
    event: 'enrollment_email_failed',
    requestId: 'passkey_test_123',
  }]);
});

test('registration options reject malformed enrollment tokens before database access', async (t) => {
  const { baseUrl, calls } = await startPasskeyApp(t);
  const invalidBodies = [
    {},
    { enrollmentToken: '' },
    { enrollmentToken: 'short' },
    { enrollmentToken: `${'A'.repeat(42)}=` },
    { enrollmentToken: 'A'.repeat(43), userId: 'client-controlled' },
  ];

  for (const body of invalidBodies) {
    const response = await post(baseUrl, optionsPath, body);
    const responseBody = await response.json();
    assertError(response, responseBody, 400, 'VALIDATION_ERROR');
  }

  assert.equal(calls.grantFind.length, 0);
  assert.equal(calls.challengeCreate.length, 0);
});

test('registration options reject unknown, expired, consumed, and ineligible grants', async (t) => {
  const { baseUrl, state, calls } = await startPasskeyApp(t);

  state.grant = null;
  let response = await post(baseUrl, optionsPath, { enrollmentToken });
  assertError(response, await response.json(), 400, 'INVALID_ENROLLMENT_GRANT');

  state.grant = {
    id: '0d893b4e-83f4-4f72-8a4e-8f7eb858f30a',
    userId,
    tokenHash: Buffer.alloc(32, 1),
    createdAt: new Date(Date.now() - 10_000),
    expiresAt: new Date(Date.now() - 1_000),
    consumedAt: null,
    user: state.user,
  };
  response = await post(baseUrl, optionsPath, { enrollmentToken });
  assertError(response, await response.json(), 400, 'INVALID_ENROLLMENT_GRANT');

  state.grant.expiresAt = new Date(Date.now() + 600_000);
  state.grant.consumedAt = new Date();
  response = await post(baseUrl, optionsPath, { enrollmentToken });
  assertError(response, await response.json(), 400, 'INVALID_ENROLLMENT_GRANT');

  state.grant.consumedAt = null;
  state.grant.user.status = 'DISABLED';
  response = await post(baseUrl, optionsPath, { enrollmentToken });
  assertError(response, await response.json(), 400, 'INVALID_ENROLLMENT_GRANT');

  state.grant.user.status = 'ACTIVE';
  state.grant.user.deletedAt = new Date();
  response = await post(baseUrl, optionsPath, { enrollmentToken });
  assertError(response, await response.json(), 400, 'INVALID_ENROLLMENT_GRANT');

  assert.equal(calls.challengeCreate.length, 0);
});

test('valid options atomically consume the grant and store a user-bound challenge', async (t) => {
  const existingCredentialId = Buffer.from('existing-credential', 'utf8');
  const { baseUrl, state, calls } = await startPasskeyApp(t, {
    passkeys: [{
      credentialId: existingCredentialId,
      transports: ['USB', 'HYBRID'],
    }],
  });
  const response = await post(baseUrl, optionsPath, { enrollmentToken });
  const body = await response.json();
  const challengeData = calls.challengeCreate[0].data;
  const optionsArgs = calls.options[0];

  assert.equal(response.status, 200);
  assert.deepEqual(Object.keys(body).sort(), ['ceremonyId', 'options']);
  assert.equal(state.grant.consumedAt instanceof Date, true);
  assert.equal(challengeData.userId, userId);
  assert.equal(challengeData.challenge.length, 32);
  assert.equal(challengeData.expiresAt.getTime() - Date.now() > 110_000, true);
  assert.equal(challengeData.expiresAt.getTime() - Date.now() <= 120_000, true);
  assert.equal(optionsArgs.rpID, 'localhost');
  assert.equal(optionsArgs.rpName, 'Passkey Auth Research');
  assert.equal(optionsArgs.userName, 'researcher@example.com');
  assert.equal(optionsArgs.userID.length, 16);
  assert.equal(optionsArgs.userID.toString('hex'), userId.replaceAll('-', ''));
  assert.deepEqual(optionsArgs.challenge, challengeData.challenge);
  assert.equal(optionsArgs.attestationType, 'none');
  assert.equal(optionsArgs.timeout, 120_000);
  assert.deepEqual(optionsArgs.authenticatorSelection, {
    residentKey: 'required',
    requireResidentKey: true,
    userVerification: 'required',
  });
  assert.deepEqual(optionsArgs.excludeCredentials, [{
    id: existingCredentialId.toString('base64url'),
    transports: ['usb', 'hybrid'],
  }]);
  assert.equal(body.options.challenge, challengeData.challenge.toString('base64url'));
  assert.equal(calls.order.indexOf('grant_claim') < calls.order.indexOf('challenge_create'), true);
  assert.match(calls.grantClaim[0].sql, /clock_timestamp\(\)/);
  assert.match(calls.grantClaim[0].sql, /LEAST\(clock_timestamp\(\), "expires_at"\)/);
  assert.deepEqual(calls.grantClaim[0].values, [grantId]);
  assert.equal(JSON.stringify(body).includes(enrollmentToken), false);
});

test('grant expiry is rechecked with the database clock at claim time', async (t) => {
  const { baseUrl, calls } = await startPasskeyApp(t, {
    grant: {
      id: grantId,
      userId,
      tokenHash: Buffer.alloc(32, 1),
      createdAt: new Date(Date.now() - 1_000),
      expiresAt: new Date(Date.now() + 1_000),
      consumedAt: null,
      user: {
        id: userId,
        email: 'researcher@example.com',
        displayName: 'Researcher',
        status: 'ACTIVE',
        deletedAt: null,
        passkeys: [],
      },
    },
    databaseNow: new Date(Date.now() + 2_000),
  });
  const response = await post(baseUrl, optionsPath, { enrollmentToken });

  assertError(response, await response.json(), 400, 'INVALID_ENROLLMENT_GRANT');
  assert.equal(calls.options.length, 1);
  assert.equal(calls.grantClaim.length, 1);
  assert.equal(calls.challengeCreate.length, 0);
});

test('concurrent options requests can consume a grant only once', async (t) => {
  const { baseUrl, calls } = await startPasskeyApp(t);
  const responses = await Promise.all([
    post(baseUrl, optionsPath, { enrollmentToken }),
    post(baseUrl, optionsPath, { enrollmentToken }),
  ]);
  const bodies = await Promise.all(responses.map((response) => response.json()));

  assert.deepEqual(responses.map((response) => response.status).sort(), [200, 400]);
  assert.equal(bodies.filter((body) => body.error?.code === 'INVALID_ENROLLMENT_GRANT').length, 1);
  assert.equal(calls.grantFind.length, 2);
  assert.equal(calls.grantClaim.length >= 1 && calls.grantClaim.length <= 2, true);
  assert.equal(calls.challengeCreate.length, 1);
});

test('options database failures return a sanitized 503 response', async (t) => {
  const databaseSecret = 'postgresql://user:password@database.invalid/research';
  const { baseUrl, entries } = await startPasskeyApp(t, {
    grantFindError: new Error(databaseSecret),
  });
  const response = await post(baseUrl, optionsPath, { enrollmentToken });
  const body = await response.json();

  assertError(response, body, 503, 'DATABASE_UNAVAILABLE');
  assert.equal(JSON.stringify(body).includes(databaseSecret), false);
  assert.equal(JSON.stringify(entries).includes(databaseSecret), false);
});
