import argon2 from 'argon2';

import {
  DatabaseUnavailableError,
  InvalidCredentialsError,
  ValidationError,
  WeakPasswordError,
} from '../security/errors.js';
import { assertPlainObject } from '../security/validation.js';

const ARGON2_OPTIONS = Object.freeze({
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
});

export const DUMMY_PASSWORD_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$DfpEUhDBqdeYbCTEoAoQsw$WlnQB8Ham2hkKvp+cH+8+XQmagIMfXsa7ZD2tAf1yTs';

const PASSWORD_MIN_LENGTH = 12;
const PASSWORD_MAX_LENGTH = 128;
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;

export function requireExactProperties(value, expectedProperties) {
  const body = assertPlainObject(value);

  const actualProperties = Object.keys(body).sort();
  const expected = [...expectedProperties].sort();

  if (
    actualProperties.length !== expected.length ||
    actualProperties.some(
      (property, index) => property !== expected[index],
    )
  ) {
    throw new ValidationError();
  }

  return body;
}

export function validateNewPassword(value) {
  if (
    typeof value !== 'string' ||
    value.length < PASSWORD_MIN_LENGTH ||
    value.length > PASSWORD_MAX_LENGTH ||
    CONTROL_CHARACTERS.test(value)
  ) {
    throw new WeakPasswordError();
  }

  return value;
}

export function requireLoginPassword(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > PASSWORD_MAX_LENGTH ||
    CONTROL_CHARACTERS.test(value)
  ) {
    throw new InvalidCredentialsError();
  }

  return value;
}

export async function hashPassword(password) {
  try {
    return await argon2.hash(password, ARGON2_OPTIONS);
  } catch {
    throw new DatabaseUnavailableError(
      'Password service is temporarily unavailable',
    );
  }
}

export async function passwordMatches(passwordHash, password) {
  try {
    return await argon2.verify(passwordHash, password);
  } catch {
    return false;
  }
}
