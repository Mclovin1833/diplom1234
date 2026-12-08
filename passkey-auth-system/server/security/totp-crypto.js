import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
} from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_PATTERN = /^[A-Z2-7]+$/;
const RECOVERY_CODE_PATTERN = /^[A-Z2-7]{16}$/;
const TOTP_DIGITS = 6;
const TOTP_PERIOD_SECONDS = 30;
const TOTP_WINDOW = 1;
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const SECRET_BYTES = 20;
const RECOVERY_CODE_BYTES = 10;

function assertKey(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new Error('INVALID_ENCRYPTION_KEY');
  }
}

function toBuffer(value) {
  if (Buffer.isBuffer(value)) {
    return value;
  }

  if (value instanceof Uint8Array) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }

  return null;
}

function assertBuffer(value, length) {
  const buffer = toBuffer(value);

  if (buffer === null || buffer.length !== length) {
    throw new Error('INVALID_CREDENTIAL_STATE');
  }

  return buffer;
}

export function encodeBase32(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';

  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;

    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

export function decodeBase32(value) {
  if (typeof value !== 'string') {
    throw new Error('INVALID_BASE32');
  }

  const normalized = value.trim().toUpperCase().replace(/=+$/, '');

  if (normalized.length === 0 || !BASE32_PATTERN.test(normalized)) {
    throw new Error('INVALID_BASE32');
  }

  let bits = 0;
  let accumulator = 0;
  const bytes = [];

  for (const character of normalized) {
    const index = BASE32_ALPHABET.indexOf(character);
    accumulator = (accumulator << 5) | index;
    bits += 5;

    if (bits >= 8) {
      bytes.push((accumulator >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

export function generateTotpSecret() {
  return encodeBase32(randomBytes(SECRET_BYTES));
}

function generateHotp(secret, counter) {
  const key = decodeBase32(secret);

  if (key.length < 10) {
    throw new Error('INVALID_TOTP_SECRET');
  }

  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(BigInt(counter));

  const digest = createHmac('sha1', key).update(counterBuffer).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, '0');
}

function timeStep(timestamp) {
  return Math.floor(timestamp / (TOTP_PERIOD_SECONDS * 1000));
}

export function generateTotpCode(secret, timestamp = Date.now()) {
  return generateHotp(secret, timeStep(timestamp));
}

function codesMatch(expected, provided) {
  if (expected.length !== provided.length) {
    return false;
  }

  let difference = 0;

  for (let index = 0; index < expected.length; index += 1) {
    difference |= expected.charCodeAt(index) ^ provided.charCodeAt(index);
  }

  return difference === 0;
}

export function verifyTotpCode(
  secret,
  code,
  { timestamp = Date.now(), lastUsedStep = null, window = TOTP_WINDOW } = {},
) {
  if (typeof code !== 'string') {
    return { valid: false, step: null, reason: 'TOTP_CODE_INVALID' };
  }

  const normalized = code.trim();

  if (!new RegExp(`^\\d{${TOTP_DIGITS}}$`).test(normalized)) {
    return { valid: false, step: null, reason: 'TOTP_CODE_INVALID' };
  }

  const currentStep = timeStep(timestamp);
  let matchedStep = null;

  for (let offset = -window; offset <= window; offset += 1) {
    const candidateStep = currentStep + offset;

    if (candidateStep < 0) {
      continue;
    }

    if (
      codesMatch(
        generateHotp(secret, candidateStep),
        normalized,
      )
    ) {
      matchedStep = candidateStep;
      break;
    }
  }

  if (matchedStep === null) {
    return { valid: false, step: null, reason: 'TOTP_CODE_INVALID' };
  }

  if (
    lastUsedStep !== null &&
    BigInt(matchedStep) <= BigInt(lastUsedStep)
  ) {
    return { valid: false, step: matchedStep, reason: 'TOTP_CODE_REPLAYED' };
  }

  return { valid: true, step: matchedStep, reason: null };
}

export function buildTotpProvisioningUri({ issuer, email, secret }) {
  const label = encodeURIComponent(`${issuer}:${email}`);
  const parameters = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SECONDS),
  });

  return `otpauth://totp/${label}?${parameters.toString()}`;
}

export function encryptTotpSecret(secret, key) {
  assertKey(key);

  if (typeof secret !== 'string' || secret.length === 0) {
    throw new Error('INVALID_TOTP_SECRET');
  }

  const nonce = randomBytes(GCM_NONCE_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const ciphertext = Buffer.concat([
    cipher.update(secret, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return { ciphertext, nonce, authTag };
}

export function decryptTotpSecret({ ciphertext, nonce, authTag, key }) {
  assertKey(key);
  const nonceBuffer = assertBuffer(nonce, GCM_NONCE_BYTES);
  const authTagBuffer = assertBuffer(authTag, GCM_TAG_BYTES);
  const ciphertextBuffer = toBuffer(ciphertext);

  if (ciphertextBuffer === null || ciphertextBuffer.length === 0) {
    throw new Error('INVALID_CREDENTIAL_STATE');
  }

  const decipher = createDecipheriv('aes-256-gcm', key, nonceBuffer);

  decipher.setAuthTag(authTagBuffer);

  return Buffer.concat([
    decipher.update(ciphertextBuffer),
    decipher.final(),
  ]).toString('utf8');
}

export function generateRecoveryCodes(count = 10) {
  if (!Number.isSafeInteger(count) || count < 1 || count > 50) {
    throw new Error('INVALID_RECOVERY_CODE_COUNT');
  }

  return Array.from({ length: count }, () => {
    const raw = encodeBase32(randomBytes(RECOVERY_CODE_BYTES));

    return raw.match(/.{1,4}/g).join('-');
  });
}

export function normalizeRecoveryCode(value) {
  if (typeof value !== 'string' || value.length > 64) {
    return null;
  }

  const normalized = value.toUpperCase().replace(/[\s-]/g, '');

  return RECOVERY_CODE_PATTERN.test(normalized) ? normalized : null;
}

export function hashRecoveryCode(code, pepper) {
  assertKey(pepper);

  const normalized = normalizeRecoveryCode(code);

  if (normalized === null) {
    return null;
  }

  return createHmac('sha256', pepper)
    .update(normalized, 'utf8')
    .digest();
}

export const TOTP_CONSTANTS = Object.freeze({
  digits: TOTP_DIGITS,
  periodSeconds: TOTP_PERIOD_SECONDS,
  window: TOTP_WINDOW,
  secretBytes: SECRET_BYTES,
  recoveryCodeBytes: RECOVERY_CODE_BYTES,
});
