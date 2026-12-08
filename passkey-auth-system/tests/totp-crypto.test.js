import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';

import {
  buildTotpProvisioningUri,
  decodeBase32,
  decryptTotpSecret,
  encodeBase32,
  encryptTotpSecret,
  generateRecoveryCodes,
  generateTotpCode,
  generateTotpSecret,
  hashRecoveryCode,
  normalizeRecoveryCode,
  verifyTotpCode,
} from '../server/security/totp-crypto.js';

const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

test('base32 encoding matches the RFC 6238 reference secret', () => {
  assert.equal(
    encodeBase32(Buffer.from('12345678901234567890', 'ascii')),
    RFC_SECRET,
  );
  assert.equal(
    decodeBase32(RFC_SECRET).toString('ascii'),
    '12345678901234567890',
  );
  assert.equal(decodeBase32('gezd gnbv'.replace(' ', '')).length, 5);

  assert.throws(() => decodeBase32(''), /INVALID_BASE32/);
  assert.throws(() => decodeBase32('0189'), /INVALID_BASE32/);
});

test('six-digit TOTP output matches RFC 6238 vectors', () => {
  const vectors = [
    [59_000, '287082'],
    [1_111_111_109_000, '081804'],
    [1_111_111_111_000, '050471'],
    [1_234_567_890_000, '005924'],
    [2_000_000_000_000, '279037'],
    [20_000_000_000_000, '353130'],
  ];

  for (const [timestamp, expected] of vectors) {
    assert.equal(generateTotpCode(RFC_SECRET, timestamp), expected);
  }
});

test('verification accepts the current window and rejects replay', () => {
  const timestamp = 1_234_567_890_000;
  const current = generateTotpCode(RFC_SECRET, timestamp);
  const previous = generateTotpCode(RFC_SECRET, timestamp - 30_000);

  const currentResult = verifyTotpCode(RFC_SECRET, current, { timestamp });
  assert.equal(currentResult.valid, true);
  assert.equal(typeof currentResult.step, 'number');

  const replay = verifyTotpCode(RFC_SECRET, current, {
    timestamp,
    lastUsedStep: currentResult.step,
  });
  assert.equal(replay.valid, false);
  assert.equal(replay.reason, 'TOTP_CODE_REPLAYED');

  const previousResult = verifyTotpCode(RFC_SECRET, previous, {
    timestamp,
    lastUsedStep: currentResult.step - 1,
  });
  assert.equal(previousResult.valid, false);
  assert.equal(previousResult.reason, 'TOTP_CODE_REPLAYED');

  assert.equal(
    verifyTotpCode(RFC_SECRET, '000000', { timestamp }).reason,
    'TOTP_CODE_INVALID',
  );
  assert.equal(
    verifyTotpCode(RFC_SECRET, '12345', { timestamp }).reason,
    'TOTP_CODE_INVALID',
  );
});

test('generated secrets are canonical 160-bit base32 values', () => {
  const first = generateTotpSecret();
  const second = generateTotpSecret();

  assert.equal(first.length, 32);
  assert.match(first, /^[A-Z2-7]{32}$/);
  assert.equal(decodeBase32(first).length, 20);
  assert.notEqual(first, second);
});

test('AES-256-GCM encryption round-trips and rejects tampering', () => {
  const key = randomBytes(32);
  const secret = generateTotpSecret();
  const encrypted = encryptTotpSecret(secret, key);

  assert.equal(encrypted.ciphertext.includes(Buffer.from(secret)), false);

  assert.equal(
    decryptTotpSecret({
      ciphertext: encrypted.ciphertext,
      nonce: encrypted.nonce,
      authTag: encrypted.authTag,
      key,
    }),
    secret,
  );

  const tampered = Buffer.from(encrypted.ciphertext);
  tampered[0] ^= 0xff;

  assert.throws(
    () =>
      decryptTotpSecret({
        ciphertext: tampered,
        nonce: encrypted.nonce,
        authTag: encrypted.authTag,
        key,
      }),
    /Unsupported state|unable to authenticate/i,
  );

  assert.throws(
    () =>
      decryptTotpSecret({
        ciphertext: encrypted.ciphertext,
        nonce: encrypted.nonce,
        authTag: encrypted.authTag,
        key: randomBytes(16),
      }),
    /INVALID_ENCRYPTION_KEY/,
  );

  assert.equal(
    decryptTotpSecret({
      ciphertext: new Uint8Array(encrypted.ciphertext),
      nonce: new Uint8Array(encrypted.nonce),
      authTag: new Uint8Array(encrypted.authTag),
      key,
    }),
    secret,
  );
});

test('recovery codes are grouped, normalized, and hashed with the pepper', () => {
  const codes = generateRecoveryCodes(10);

  assert.equal(codes.length, 10);
  assert.equal(new Set(codes).size, 10);

  for (const code of codes) {
    assert.match(code, /^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$/);
    assert.equal(normalizeRecoveryCode(code.toLowerCase()), code.replaceAll('-', ''));
    assert.equal(normalizeRecoveryCode(code.replaceAll('-', ' ')), code.replaceAll('-', ''));
  }

  const pepper = randomBytes(32);
  const otherPepper = randomBytes(32);
  const first = hashRecoveryCode(codes[0], pepper);
  const second = hashRecoveryCode(codes[0].toLowerCase(), pepper);
  const other = hashRecoveryCode(codes[0], otherPepper);

  assert.equal(first.length, 32);
  assert.deepEqual(first, second);
  assert.notDeepEqual(first, other);
  assert.equal(hashRecoveryCode('not a code', pepper), null);
});

test('provisioning URIs contain only non-secret setup metadata', () => {
  const secret = generateTotpSecret();
  const uri = buildTotpProvisioningUri({
    issuer: 'Passkey Auth Research',
    email: 'researcher@example.com',
    secret,
  });
  const parsed = new URL(uri);

  assert.equal(parsed.protocol, 'otpauth:');
  assert.equal(parsed.host, 'totp');
  assert.equal(parsed.searchParams.get('secret'), secret);
  assert.equal(parsed.searchParams.get('issuer'), 'Passkey Auth Research');
  assert.equal(parsed.searchParams.get('algorithm'), 'SHA1');
  assert.equal(parsed.searchParams.get('digits'), '6');
  assert.equal(parsed.searchParams.get('period'), '30');
  assert.equal(
    decodeURIComponent(parsed.pathname).includes('researcher@example.com'),
    true,
  );
});
