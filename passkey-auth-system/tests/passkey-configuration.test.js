import test from 'node:test';
import assert from 'node:assert/strict';
import { createDevelopmentMailer } from '../server/auth/development-mailer.js';
import {
  ConfigurationError,
  loadSecurityConfig,
} from '../server/security/config.js';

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

test('WebAuthn and Mailpit configuration uses bounded local-development defaults', () => {
  const config = loadSecurityConfig(configEnv('development'));

  assert.equal(config.webauthn.rpId, 'localhost');
  assert.equal(config.webauthn.rpName, 'Passkey Auth Research');
  assert.equal(config.webauthn.origin, 'http://localhost:5173');
  assert.equal(config.webauthn.challengeTtlMs, 120_000);
  assert.equal(config.webauthn.enrollmentGrantTtlMs, 600_000);
  assert.equal(config.mail.host, '127.0.0.1');
  assert.equal(config.mail.port, 1025);
  assert.equal(config.mail.from, 'passkey-research@localhost.test');
  assert.equal(config.mail.developmentOnly, true);
});

test('production accepts only an HTTPS origin matching the RP ID', () => {
  const config = loadSecurityConfig(configEnv('production', {
    WEBAUTHN_RP_ID: 'auth.example.com',
    WEBAUTHN_ORIGIN: 'https://auth.example.com',
    WEBAUTHN_CHALLENGE_TTL_MS: '30000',
    WEBAUTHN_ENROLLMENT_GRANT_TTL_MS: '1800000',
  }));

  assert.equal(config.webauthn.rpId, 'auth.example.com');
  assert.equal(config.webauthn.origin, 'https://auth.example.com');
  assert.equal(config.webauthn.challengeTtlMs, 30_000);
  assert.equal(config.webauthn.enrollmentGrantTtlMs, 1_800_000);
});

test('invalid WebAuthn origins are rejected at startup', () => {
  const invalidOrigins = [
    'not-a-url',
    'ftp://localhost',
    'http://user:password@localhost',
    'http://localhost/register',
    'http://localhost?query=true',
    'http://localhost#fragment',
    'http://evil.example',
  ];

  for (const origin of invalidOrigins) {
    assert.throws(
      () => loadSecurityConfig(configEnv('development', { WEBAUTHN_ORIGIN: origin })),
      ConfigurationError,
    );
  }

  assert.throws(
    () => loadSecurityConfig(configEnv('production', {
      WEBAUTHN_RP_ID: 'auth.example.com',
      WEBAUTHN_ORIGIN: 'http://auth.example.com',
    })),
    ConfigurationError,
  );
});

test('invalid RP IDs and TTL values are rejected at startup', () => {
  for (const rpId of ['https://localhost', 'bad_host', '-bad.example', 'bad-.example', '']) {
    assert.throws(
      () => loadSecurityConfig(configEnv('development', { WEBAUTHN_RP_ID: rpId })),
      ConfigurationError,
    );
  }

  for (const value of ['29999', '300001', '12.5', 'not-a-number']) {
    assert.throws(
      () => loadSecurityConfig(configEnv('development', {
        WEBAUTHN_CHALLENGE_TTL_MS: value,
      })),
      ConfigurationError,
    );
  }

  for (const value of ['59999', '1800001', '12.5', 'not-a-number']) {
    assert.throws(
      () => loadSecurityConfig(configEnv('development', {
        WEBAUTHN_ENROLLMENT_GRANT_TTL_MS: value,
      })),
      ConfigurationError,
    );
  }
});

test('Mailpit configuration refuses non-loopback SMTP and invalid sender or port values', () => {
  for (const host of ['smtp.example.com', '192.0.2.10', '0.0.0.0']) {
    assert.throws(
      () => loadSecurityConfig(configEnv('development', { MAILPIT_SMTP_HOST: host })),
      ConfigurationError,
    );
  }

  for (const port of ['0', '65536', '1025.5', 'not-a-number']) {
    assert.throws(
      () => loadSecurityConfig(configEnv('development', { MAILPIT_SMTP_PORT: port })),
      ConfigurationError,
    );
  }

  for (const from of ['invalid', 'sender@localhost', 'sender@example.com\r\nBcc: other@example.com']) {
    assert.throws(
      () => loadSecurityConfig(configEnv('development', { MAILPIT_FROM_EMAIL: from })),
      ConfigurationError,
    );
  }
});

test('development mailer cannot be created for test or production environments', () => {
  for (const nodeEnv of ['test', 'production']) {
    const config = loadSecurityConfig(configEnv(nodeEnv, {
      ...(nodeEnv === 'production' ? {
        WEBAUTHN_RP_ID: 'auth.example.com',
        WEBAUTHN_ORIGIN: 'https://auth.example.com',
      } : {}),
    }));

    assert.throws(() => createDevelopmentMailer(config), ConfigurationError);
  }

  const config = loadSecurityConfig(configEnv('development'));
  const mailer = createDevelopmentMailer(config);
  assert.equal(typeof mailer.sendEnrollmentLink, 'function');
  mailer.close();
});
