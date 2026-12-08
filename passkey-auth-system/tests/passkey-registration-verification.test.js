import test from 'node:test';
import assert from 'node:assert/strict';
import { createRegistrationFixture } from './helpers/webauthn-fixture.js';
import {
  assertError,
  ceremonyId,
  post,
  startPasskeyApp,
  userId,
} from './helpers/passkey-app.js';

const verifyPath = '/api/auth/passkey/registration/verify';

function verificationBody(response) {
  return { ceremonyId, response };
}

async function startVerificationApp(t, options = {}) {
  const app = await startPasskeyApp(t, options);
  const fixture = createRegistrationFixture({ challenge: app.state.challenge.challenge });
  return { ...app, fixture };
}

test('valid registration uses real SimpleWebAuthn verification and persists mapped metadata', async (t) => {
  const { baseUrl, state, calls, entries, fixture } = await startVerificationApp(t);
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));
  const body = await response.json();

  assert.equal(response.status, 201);
  assert.deepEqual(body, { status: 'registered' });
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal(state.challenge.consumedAt instanceof Date, true);
  assert.equal(calls.verify.length, 1);
  assert.equal(calls.verify[0].expectedChallenge, state.challenge.challenge.toString('base64url'));
  assert.equal(calls.verify[0].expectedOrigin, 'http://localhost:5173');
  assert.equal(calls.verify[0].expectedRPID, 'localhost');
  assert.equal(calls.verify[0].expectedType, 'webauthn.create');
  assert.equal(calls.verify[0].requireUserPresence, true);
  assert.equal(calls.verify[0].requireUserVerification, true);
  assert.equal(calls.credentialCreate.length, 1);

  const credential = calls.credentialCreate[0].data;
  assert.deepEqual(credential.credentialId, fixture.credentialId);
  assert.deepEqual(credential.publicKey, fixture.publicKey);
  assert.equal(credential.signCounter, 7n);
  assert.equal(credential.backupEligible, true);
  assert.equal(credential.backupState, true);
  assert.equal(credential.deviceType, 'MULTI_DEVICE');
  assert.equal(credential.authenticatorAttachment, 'CROSS_PLATFORM');
  assert.deepEqual(credential.transports, ['INTERNAL', 'USB', 'HYBRID']);
  assert.deepEqual(credential.aaguid, fixture.aaguid);
  assert.equal(credential.userId, state.challenge.userId);
  assert.deepEqual(Object.keys(credential).sort(), [
    'aaguid',
    'authenticatorAttachment',
    'backupEligible',
    'backupState',
    'credentialId',
    'deviceType',
    'publicKey',
    'signCounter',
    'transports',
    'userId',
  ]);
  assert.equal(calls.order.includes('challenge_claim'), true);
  assert.equal(calls.order.includes('verify'), true);
  assert.equal(calls.order.includes('credential_create'), true);
  assert.equal(calls.order.indexOf('challenge_claim') < calls.order.indexOf('verify'), true);
  assert.equal(calls.order.indexOf('verify') < calls.order.indexOf('credential_create'), true);
  assert.match(calls.challengeClaim[0].sql, /clock_timestamp\(\)/);
  assert.match(calls.challengeClaim[0].sql, /LEAST\(clock_timestamp\(\), "expires_at"\)/);
  assert.deepEqual(calls.challengeClaim[0].values, [ceremonyId]);
  assert.equal(calls.userLock.length, 1);
  assert.match(calls.userLock[0].sql, /FOR UPDATE/);
  assert.deepEqual(calls.userLock[0].values, [state.challenge.userId]);
  assert.equal(calls.order.indexOf('user_lock') < calls.order.indexOf('credential_create'), true);

  const logs = JSON.stringify(entries);
  assert.equal(logs.includes(state.challenge.challenge.toString('base64url')), false);
  assert.equal(logs.includes(state.challenge.challenge.toString('hex')), false);
  assert.equal(logs.includes(fixture.responseJSON.rawId), false);
  assert.equal(logs.includes(fixture.publicKey.toString('hex')), false);
  assert.equal(logs.includes(fixture.publicKey.toString('base64url')), false);
});

test('wrong challenge is rejected and consumed before persistence', async (t) => {
  const { baseUrl, state, calls } = await startVerificationApp(t);
  const fixture = createRegistrationFixture({ challenge: Buffer.alloc(32, 9) });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));
  const body = await response.json();

  assertError(response, body, 400, 'INVALID_REGISTRATION_RESPONSE');
  assert.equal(state.challenge.consumedAt instanceof Date, true);
  assert.equal(calls.credentialCreate.length, 0);
});

test('wrong origin is rejected by real verification', async (t) => {
  const { baseUrl, state, calls } = await startVerificationApp(t);
  const fixture = createRegistrationFixture({
    challenge: state.challenge.challenge,
    origin: 'https://attacker.example',
  });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));

  assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_RESPONSE');
  assert.equal(calls.credentialCreate.length, 0);
});

test('wrong RP ID is rejected by real verification', async (t) => {
  const { baseUrl, state, calls } = await startVerificationApp(t);
  const fixture = createRegistrationFixture({
    challenge: state.challenge.challenge,
    rpId: 'evil.example',
  });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));

  assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_RESPONSE');
  assert.equal(calls.credentialCreate.length, 0);
});

test('malformed registration response is sanitized and consumes the challenge', async (t) => {
  const { baseUrl, state, calls } = await startVerificationApp(t);
  const response = await post(baseUrl, verifyPath, verificationBody({
    id: 'not-a-credential',
    rawId: 'not-a-credential',
    response: {},
    type: 'public-key',
  }));

  assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_RESPONSE');
  assert.equal(state.challenge.consumedAt instanceof Date, true);
  assert.equal(calls.credentialCreate.length, 0);
});

test('registration without user verification is rejected', async (t) => {
  const { baseUrl, state, calls } = await startVerificationApp(t);
  const fixture = createRegistrationFixture({
    challenge: state.challenge.challenge,
    flags: 0x59,
  });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));

  assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_RESPONSE');
  assert.equal(calls.credentialCreate.length, 0);

  const retry = createRegistrationFixture({ challenge: state.challenge.challenge });
  const retryResponse = await post(baseUrl, verifyPath, verificationBody(retry.responseJSON));
  assertError(retryResponse, await retryResponse.json(), 400, 'INVALID_REGISTRATION_CHALLENGE');
  assert.equal(calls.verify.length, 1);
});

test('challenge expiry is rechecked with the database clock before verification', async (t) => {
  const { baseUrl, state, calls } = await startPasskeyApp(t, {
    challenge: {
      id: ceremonyId,
      userId,
      challenge: Buffer.alloc(32, 2),
      createdAt: new Date(Date.now() - 1_000),
      expiresAt: new Date(Date.now() + 1_000),
      consumedAt: null,
      user: { id: userId, status: 'ACTIVE', deletedAt: null },
    },
    databaseNow: new Date(Date.now() + 2_000),
  });
  const fixture = createRegistrationFixture({ challenge: state.challenge.challenge });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));

  assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_CHALLENGE');
  assert.equal(calls.challengeClaim.length, 1);
  assert.equal(calls.verify.length, 0);
  assert.equal(calls.credentialCreate.length, 0);
});

test('expired and consumed challenges are rejected before cryptographic verification', async (t) => {
  const expired = await startVerificationApp(t);
  expired.state.challenge.expiresAt = new Date(Date.now() - 1);
  let response = await post(expired.baseUrl, verifyPath, verificationBody(expired.fixture.responseJSON));

  assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_CHALLENGE');
  assert.equal(expired.calls.verify.length, 0);
  assert.equal(expired.calls.challengeClaim.length, 0);

  const consumed = await startVerificationApp(t);
  consumed.state.challenge.consumedAt = new Date();
  response = await post(consumed.baseUrl, verifyPath, verificationBody(consumed.fixture.responseJSON));

  assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_CHALLENGE');
  assert.equal(consumed.calls.verify.length, 0);
  assert.equal(consumed.calls.credentialCreate.length, 0);
});

test('concurrent verification can persist a challenge only once', async (t) => {
  const { baseUrl, calls, fixture } = await startVerificationApp(t);
  const responses = await Promise.all([
    post(baseUrl, verifyPath, verificationBody(fixture.responseJSON)),
    post(baseUrl, verifyPath, verificationBody(fixture.responseJSON)),
  ]);
  const bodies = await Promise.all(responses.map((response) => response.json()));

  assert.deepEqual(responses.map((response) => response.status).sort(), [201, 400]);
  assert.equal(bodies.filter((body) => body.error?.code === 'INVALID_REGISTRATION_CHALLENGE').length, 1);
  assert.equal(calls.challengeClaim.length >= 1 && calls.challengeClaim.length <= 2, true);
  assert.equal(calls.verify.length, 1);
  assert.equal(calls.credentialCreate.length, 1);
});

test('duplicate credential IDs return a sanitized conflict', async (t) => {
  const databaseSecret = 'postgresql://user:password@database.invalid/research';
  const { baseUrl, calls, entries, fixture } = await startVerificationApp(t, {
    credentialCreateError: Object.assign(new Error(databaseSecret), {
      code: 'P2002',
      meta: { target: 'credentialId' },
    }),
  });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));
  const body = await response.json();

  assertError(response, body, 409, 'CREDENTIAL_ALREADY_REGISTERED');
  assert.equal(JSON.stringify(body).includes(databaseSecret), false);
  assert.equal(JSON.stringify(entries).includes(databaseSecret), false);
});

test('account becoming ineligible before persistence prevents credential creation', async (t) => {
  const { baseUrl, state, calls, fixture } = await startVerificationApp(t);
  state.user = null;
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));

  assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_CHALLENGE');
  assert.equal(calls.userLock.length, 1);
  assert.equal(calls.credentialCreate.length, 0);
});

test('credential persistence failures return a sanitized unavailable response', async (t) => {
  const databaseSecret = 'postgresql://user:password@database.invalid/research';
  const { baseUrl, entries, fixture } = await startVerificationApp(t, {
    credentialCreateError: new Error(databaseSecret),
  });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));
  const body = await response.json();

  assertError(response, body, 503, 'DATABASE_UNAVAILABLE');
  assert.equal(JSON.stringify(body).includes(databaseSecret), false);
  assert.equal(JSON.stringify(entries).includes(databaseSecret), false);
});

test('single-device platform passkeys map backup, device, attachment, and newer transports', async (t) => {
  const { baseUrl, state, calls } = await startPasskeyApp(t);
  const fixture = createRegistrationFixture({
    challenge: state.challenge.challenge,
    flags: 0x45,
    counter: 0,
    authenticatorAttachment: 'platform',
    transports: ['internal', 'cable', 'smart-card'],
  });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));

  assert.equal(response.status, 201);
  assert.deepEqual(await response.json(), { status: 'registered' });
  const credential = calls.credentialCreate[0].data;
  assert.equal(credential.signCounter, 0n);
  assert.equal(credential.backupEligible, false);
  assert.equal(credential.backupState, false);
  assert.equal(credential.deviceType, 'SINGLE_DEVICE');
  assert.equal(credential.authenticatorAttachment, 'PLATFORM');
  assert.deepEqual(credential.transports, ['INTERNAL', 'CABLE', 'SMART_CARD']);
});

test('disabled and deleted users cannot start or finish a registration ceremony', async (t) => {
  for (const status of ['DISABLED', 'DELETED']) {
    const { baseUrl, state, calls, fixture } = await startVerificationApp(t);
    if (status === 'DISABLED') {
      state.challenge.user.status = 'DISABLED';
    } else {
      state.challenge.user.deletedAt = new Date();
    }

    const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));
    assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_CHALLENGE');
    assert.equal(calls.challengeClaim.length, 0);
    assert.equal(calls.verify.length, 0);
    assert.equal(calls.credentialCreate.length, 0);
  }
});

test('verification metadata with a mismatched origin or RP ID is rejected defensively', async (t) => {
  for (const mismatch of ['origin', 'rpID']) {
    const { baseUrl, calls, fixture } = await startVerificationApp(t, {
      async verifyRegistrationResponse() {
        return {
          verified: true,
          registrationInfo: {
            origin: mismatch === 'origin' ? 'https://attacker.example' : 'http://localhost:5173',
            rpID: mismatch === 'rpID' ? 'attacker.example' : 'localhost',
            credential: {
              id: fixture.responseJSON.rawId,
              publicKey: fixture.publicKey,
              counter: 7,
              transports: ['internal'],
            },
            credentialDeviceType: 'multiDevice',
            credentialBackedUp: true,
            aaguid: '00112233-4455-6677-8899-aabbccddeeff',
            userVerified: true,
          },
        };
      },
    });
    const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));

    assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_RESPONSE');
    assert.equal(calls.credentialCreate.length, 0);
  }
});

test('unknown authenticator transports are rejected rather than silently discarded', async (t) => {
  const { baseUrl, state, calls } = await startVerificationApp(t);
  const fixture = createRegistrationFixture({
    challenge: state.challenge.challenge,
    transports: ['internal', 'carrier-pigeon'],
  });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));

  assertError(response, await response.json(), 400, 'INVALID_REGISTRATION_RESPONSE');
  assert.equal(calls.verify.length, 1);
  assert.equal(calls.credentialCreate.length, 0);
});

test('verification input rejects missing fields and unexpected properties before database access', async (t) => {
  const { baseUrl, calls, fixture } = await startVerificationApp(t);
  let response = await post(baseUrl, verifyPath, {});
  assertError(response, await response.json(), 400, 'VALIDATION_ERROR');

  response = await post(baseUrl, verifyPath, {
    ...verificationBody(fixture.responseJSON),
    enrollmentToken: 'unexpected',
  });
  assertError(response, await response.json(), 400, 'VALIDATION_ERROR');

  response = await post(baseUrl, verifyPath, {
    ceremonyId: 'not-a-uuid',
    response: fixture.responseJSON,
  });
  assertError(response, await response.json(), 400, 'VALIDATION_ERROR');
  assert.equal(calls.challengeFind.length, 0);
  assert.equal(calls.verify.length, 0);
});

test('verification exception details are not written to logs', async (t) => {
  const internalDetail = 'internal-verification-detail-must-not-be-logged';
  const { baseUrl, entries, fixture } = await startVerificationApp(t, {
    verifyRegistrationResponse: async () => {
      throw new Error(internalDetail);
    },
  });
  const response = await post(baseUrl, verifyPath, verificationBody(fixture.responseJSON));
  const body = await response.json();

  assertError(response, body, 400, 'INVALID_REGISTRATION_RESPONSE');
  assert.equal(JSON.stringify(body).includes(internalDetail), false);
  assert.equal(JSON.stringify(entries).includes(internalDetail), false);
});
