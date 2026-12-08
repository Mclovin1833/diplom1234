const NODE_ENVIRONMENTS = new Set(['development', 'test', 'production']);
const SAME_SITE_VALUES = new Set(['strict', 'lax', 'none']);
const COOKIE_NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const LOOPBACK_SMTP_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;
const TEST_TOTP_ENCRYPTION_KEY =
  'NoKYDcLBs699hdROYbKCni_yse1WalFcD428vdEJazI';
const TEST_TOTP_RECOVERY_PEPPER =
  'DvqRbAeTHeJOsZPq9TZc-JVLh5lwT-cf9x3gOZ3VI_0';

export class ConfigurationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigurationError';
  }
}

function parseInteger(env, name, defaultValue, minimum, maximum) {
  const rawValue = env[name];

  if (rawValue === undefined || rawValue === '') {
    return defaultValue;
  }

  if (!/^\d+$/.test(rawValue)) {
    throw new ConfigurationError(`${name} must be a positive integer.`);
  }

  const value = Number(rawValue);

  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new ConfigurationError(`${name} is outside the allowed range.`);
  }

  return value;
}

function parseRequiredString(env, name, defaultValue, maxLength) {
  const value = (env[name] ?? defaultValue).trim();

  if (value.length === 0 || value.length > maxLength || CONTROL_CHARACTERS.test(value)) {
    throw new ConfigurationError(`${name} is invalid.`);
  }

  return value;
}

function parseRpId(value) {
  const rpId = value.toLowerCase();
  const labels = rpId.split('.');

  if (
    rpId.length > 253 ||
    labels.some((label) =>
      label.length === 0 ||
      label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
    )
  ) {
    throw new ConfigurationError('WEBAUTHN_RP_ID is invalid.');
  }

  return rpId;
}

function parseOrigin(value, { isProduction, rpId }) {
  let url;

  try {
    url = new URL(value);
  } catch {
    throw new ConfigurationError('WEBAUTHN_ORIGIN is invalid.');
  }

  if (
    !['http:', 'https:'].includes(url.protocol) ||
    url.username !== '' ||
    url.password !== '' ||
    url.pathname !== '/' ||
    url.search !== '' ||
    url.hash !== '' ||
    (isProduction && url.protocol !== 'https:')
  ) {
    throw new ConfigurationError('WEBAUTHN_ORIGIN is invalid.');
  }

  if (url.hostname.toLowerCase() !== rpId) {
    throw new ConfigurationError('WEBAUTHN_ORIGIN must match WEBAUTHN_RP_ID.');
  }

  return url.origin;
}

function parseMailFrom(value) {
  const email = value.trim();

  if (
    email.length === 0 ||
    email.length > 320 ||
    CONTROL_CHARACTERS.test(email) ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
  ) {
    throw new ConfigurationError('MAILPIT_FROM_EMAIL is invalid.');
  }

  return email;
}

function parseSecretKey(env, name, fallback) {
  const rawValue = env[name] ?? fallback;

  if (typeof rawValue !== 'string' || rawValue.length === 0) {
    throw new ConfigurationError(`${name} is required.`);
  }

  if (!/^[A-Za-z0-9_-]{43}$/.test(rawValue)) {
    throw new ConfigurationError(`${name} must be a base64url-encoded 32-byte key.`);
  }

  const key = Buffer.from(rawValue, 'base64url');

  if (key.length !== 32 || key.toString('base64url') !== rawValue) {
    throw new ConfigurationError(`${name} must be a base64url-encoded 32-byte key.`);
  }

  return key;
}

export function loadSecurityConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'development';

  if (!NODE_ENVIRONMENTS.has(nodeEnv)) {
    throw new ConfigurationError('NODE_ENV is invalid.');
  }

  const isProduction = nodeEnv === 'production';
  const cookieName = env.SESSION_COOKIE_NAME || 'passkey_session';

  if (!COOKIE_NAME_PATTERN.test(cookieName)) {
    throw new ConfigurationError('SESSION_COOKIE_NAME is invalid.');
  }

  const sameSite = (env.SESSION_COOKIE_SAME_SITE || 'strict').trim().toLowerCase();

  if (!SAME_SITE_VALUES.has(sameSite)) {
    throw new ConfigurationError('SESSION_COOKIE_SAME_SITE is invalid.');
  }

  if (sameSite === 'none' && !isProduction) {
    throw new ConfigurationError('SameSite=None requires the production environment.');
  }

  const sessionCookieMaxAgeMs = parseInteger(
    env,
    'SESSION_COOKIE_MAX_AGE_MS',
    28_800_000,
    60_000,
    86_400_000,
  );
  const requestBodyLimitBytes = parseInteger(
    env,
    'REQUEST_BODY_LIMIT_BYTES',
    16_384,
    1_024,
    1_048_576,
  );
  const rpId = parseRpId(parseRequiredString(env, 'WEBAUTHN_RP_ID', 'localhost', 253));
  const rpName = parseRequiredString(env, 'WEBAUTHN_RP_NAME', 'Passkey Auth Research', 100);
  const origin = parseOrigin(
    parseRequiredString(env, 'WEBAUTHN_ORIGIN', 'http://localhost:5173', 2_048),
    { isProduction, rpId },
  );
  const challengeTtlMs = parseInteger(
    env,
    'WEBAUTHN_CHALLENGE_TTL_MS',
    120_000,
    30_000,
    300_000,
  );
  const enrollmentGrantTtlMs = parseInteger(
    env,
    'WEBAUTHN_ENROLLMENT_GRANT_TTL_MS',
    600_000,
    60_000,
    1_800_000,
  );
  const mailHost = parseRequiredString(env, 'MAILPIT_SMTP_HOST', '127.0.0.1', 253).toLowerCase();

  if (!LOOPBACK_SMTP_HOSTS.has(mailHost)) {
    throw new ConfigurationError('MAILPIT_SMTP_HOST must be a loopback address.');
  }

  const mailPort = parseInteger(env, 'MAILPIT_SMTP_PORT', 1025, 1, 65_535);
  const mailFrom = parseMailFrom(env.MAILPIT_FROM_EMAIL ?? 'passkey-research@localhost.test');
  const totpEncryptionKeyVersion = parseInteger(
    env,
    'TOTP_ENCRYPTION_KEY_VERSION',
    1,
    1,
    2_147_483_647,
  );
  const totpChallengeTtlMs = parseInteger(
    env,
    'TOTP_CHALLENGE_TTL_MS',
    300_000,
    60_000,
    900_000,
  );
  const totpEnrollmentTtlMs = parseInteger(
    env,
    'TOTP_ENROLLMENT_TTL_MS',
    600_000,
    60_000,
    1_800_000,
  );
  const totpMaxVerificationAttempts = parseInteger(
    env,
    'TOTP_MAX_VERIFICATION_ATTEMPTS',
    5,
    3,
    10,
  );
  const totpRecoveryCodeCount = parseInteger(
    env,
    'TOTP_RECOVERY_CODE_COUNT',
    10,
    10,
    20,
  );
  const totpEncryptionKey = parseSecretKey(
    env,
    'TOTP_ENCRYPTION_KEY',
    nodeEnv === 'test' ? TEST_TOTP_ENCRYPTION_KEY : undefined,
  );
  const totpRecoveryPepper = parseSecretKey(
    env,
    'TOTP_RECOVERY_PEPPER',
    nodeEnv === 'test' ? TEST_TOTP_RECOVERY_PEPPER : undefined,
  );

  return Object.freeze({
    nodeEnv,
    isProduction,
    isDevelopment: nodeEnv === 'development',
    isTest: nodeEnv === 'test',
    requestBodyLimitBytes,
    cookie: Object.freeze({
      name: cookieName,
      httpOnly: true,
      sameSite,
      secure: isProduction,
      maxAgeMs: sessionCookieMaxAgeMs,
    }),
    headers: Object.freeze({
      enableHsts: isProduction,
    }),
    webauthn: Object.freeze({
      rpId,
      rpName,
      origin,
      challengeTtlMs,
      enrollmentGrantTtlMs,
    }),
    rateLimits: Object.freeze({
      windowMs: 15 * 60 * 1000,
      registrationMax: 20,
      enrollmentMax: 20,
      passkeyCeremonyMax: 60,
      passwordLoginMax: 60,
      totpVerifyMax: 40,
      authenticatedMutationMax: 120,
    }),
    mail: Object.freeze({
      host: mailHost,
      port: mailPort,
      from: mailFrom,
      developmentOnly: true,
    }),
    totp: Object.freeze({
      issuer: rpName,
      encryptionKey: totpEncryptionKey,
      encryptionKeyVersion: totpEncryptionKeyVersion,
      recoveryPepper: totpRecoveryPepper,
      challengeTtlMs: totpChallengeTtlMs,
      enrollmentTtlMs: totpEnrollmentTtlMs,
      maxVerificationAttempts: totpMaxVerificationAttempts,
      recoveryCodeCount: totpRecoveryCodeCount,
    }),
  });
}
