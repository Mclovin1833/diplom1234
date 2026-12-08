import { ValidationError } from './errors.js';

const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;
const EMAIL_LOCAL_PART = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
const EMAIL_DOMAIN_LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

export function requireString(value, { maxLength = 4_096, allowEmpty = false } = {}) {
  if (typeof value !== 'string') {
    throw new ValidationError();
  }

  if (value.length > maxLength || CONTROL_CHARACTERS.test(value)) {
    throw new ValidationError();
  }

  const normalized = value.trim();

  if (!allowEmpty && normalized.length === 0) {
    throw new ValidationError();
  }

  return normalized;
}

export function requireBoolean(value) {
  if (typeof value !== 'boolean') {
    throw new ValidationError();
  }

  return value;
}

export function requireInteger(value, { minimum, maximum = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new ValidationError();
  }

  return value;
}

export function assertPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ValidationError();
  }

  const prototype = Object.getPrototypeOf(value);

  if (prototype !== Object.prototype && prototype !== null) {
    throw new ValidationError();
  }

  return value;
}

export function normalizeEmail(value) {
  const email = requireString(value, { maxLength: 320 });
  const parts = email.split('@');

  if (parts.length !== 2) {
    throw new ValidationError();
  }

  const [localPart, domain] = parts;
  const domainLabels = domain.split('.');

  if (
    localPart.length === 0 ||
    localPart.length > 64 ||
    !EMAIL_LOCAL_PART.test(localPart) ||
    domain.length > 253 ||
    domainLabels.length < 2 ||
    domainLabels.some((label) => !EMAIL_DOMAIN_LABEL.test(label))
  ) {
    throw new ValidationError();
  }

  return email.toLowerCase();
}
