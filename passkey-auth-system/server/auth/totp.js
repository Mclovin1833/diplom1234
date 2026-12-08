import { createHash, randomBytes } from 'node:crypto';

import QRCode from 'qrcode';

import {
  createSession,
  createSessionCookie,
  revokeOtherSessions,
} from './session.js';

import {
  createCsrfCookie,
  csrfTokenMatches,
  generateCsrfToken,
  recordCsrfRejection,
} from './csrf.js';

import { recordSecurityEvent } from './audit.js';
import {
  createFailureRateLimiter,
} from './rate-limit.js';

import {
  passwordMatches,
  requireExactProperties,
  requireLoginPassword,
} from './password-hash.js';

import {
  buildTotpProvisioningUri,
  decryptTotpSecret,
  encryptTotpSecret,
  generateRecoveryCodes,
  generateTotpSecret,
  hashRecoveryCode,
  normalizeRecoveryCode,
  verifyTotpCode,
} from '../security/totp-crypto.js';

import { parseCookieHeader } from '../security/cookies.js';

import {
  CsrfRejectedError,
  DatabaseUnavailableError,
  InvalidCredentialsError,
  InvalidCurrentPasswordError,
  InvalidTotpChallengeError,
  InvalidTotpCodeError,
  PasswordNotSetError,
  TotpAlreadyEnabledError,
  TotpEnrollmentExpiredError,
  TotpNotEnabledError,
  TotpNotPendingError,
  TotpRateLimitedError,
  TotpServiceUnavailableError,
  ValidationError,
} from '../security/errors.js';

const CHALLENGE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const TOTP_CODE_PATTERN = /^\d{6}$/;
const SIX_DIGIT_CODE_MAX_LENGTH = 32;

function getChallengeCookieName(config) {
  return `${config.cookie.name}_totp`;
}

function hashChallengeToken(token) {
  return createHash('sha256').update(token, 'utf8').digest();
}

function isCanonicalChallengeToken(value) {
  if (typeof value !== 'string' || !CHALLENGE_TOKEN_PATTERN.test(value)) {
    return false;
  }

  const decoded = Buffer.from(value, 'base64url');

  return (
    decoded.length === 32 &&
    decoded.toString('base64url') === value
  );
}

function cookieAttributes(config) {
  const attributes = [
    'Path=/',
    'HttpOnly',
    `SameSite=${config.cookie.sameSite}`,
  ];

  if (config.cookie.secure) {
    attributes.push('Secure');
  }

  return attributes;
}

export function createTotpChallengeCookie(config, token, expiresAt) {
  if (!isCanonicalChallengeToken(token)) {
    throw new Error('INVALID_TOTP_CHALLENGE_TOKEN');
  }

  const remainingMs = expiresAt.getTime() - Date.now();

  if (remainingMs <= 0) {
    throw new Error('TOTP_CHALLENGE_EXPIRED');
  }

  const maxAgeSeconds = Math.floor(
    Math.min(remainingMs, config.totp.challengeTtlMs) / 1000,
  );

  return [
    `${getChallengeCookieName(config)}=${token}`,
    ...cookieAttributes(config),
    `Max-Age=${maxAgeSeconds}`,
  ].join('; ');
}

export function clearTotpChallengeCookie(config) {
  return [
    `${getChallengeCookieName(config)}=`,
    ...cookieAttributes(config),
    'Max-Age=0',
  ].join('; ');
}

function readChallengeToken(request, config) {
  const cookies = parseCookieHeader(request.headers.cookie);
  const token = cookies[getChallengeCookieName(config)];

  return isCanonicalChallengeToken(token) ? token : null;
}

export async function createTotpLoginChallenge(prisma, config, userId) {
  const token = randomBytes(32).toString('base64url');
  const tokenHash = hashChallengeToken(token);
  const now = new Date();
  const expiresAt = new Date(
    now.getTime() + config.totp.challengeTtlMs,
  );

  await prisma.$transaction(async (transaction) => {
    await transaction.totpLoginChallenge.deleteMany({
      where: {
        userId,
        consumedAt: null,
      },
    });

    await transaction.totpLoginChallenge.create({
      data: {
        userId,
        tokenHash,
        expiresAt,
      },
    });
  });

  return { token, expiresAt };
}

function requireSixDigitCode(value) {
  if (
    typeof value !== 'string' ||
    value.length > SIX_DIGIT_CODE_MAX_LENGTH ||
    !TOTP_CODE_PATTERN.test(value.trim())
  ) {
    throw new InvalidTotpCodeError();
  }

  return value.trim();
}

function parseLoginCode(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 64
  ) {
    return null;
  }

  const trimmed = value.trim();

  if (TOTP_CODE_PATTERN.test(trimmed)) {
    return { kind: 'totp', value: trimmed };
  }

  const normalized = normalizeRecoveryCode(trimmed);

  return normalized === null
    ? null
    : { kind: 'recovery', value: normalized };
}

function serializeUser(user) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
  };
}

function setAuthenticatedCookies(config, response, created) {
  response.setHeader('Set-Cookie', [
    createSessionCookie(
      config,
      created.token,
      created.session.expiresAt,
    ),
    createCsrfCookie(
      config,
      generateCsrfToken(),
      created.session.expiresAt,
    ),
    clearTotpChallengeCookie(config),
  ]);
}

function decryptCredentialSecret(config, credential) {
  if (
    credential.keyVersion !== config.totp.encryptionKeyVersion
  ) {
    throw new TotpServiceUnavailableError();
  }

  try {
    return decryptTotpSecret({
      ciphertext: credential.secretCiphertext,
      nonce: credential.nonce,
      authTag: credential.authTag,
      key: config.totp.encryptionKey,
    });
  } catch {
    throw new TotpServiceUnavailableError();
  }
}

export function createTotpAuthHandlers(
  config,
  {
    logger = console,
    prisma,
    rateLimits = {},
  } = {},
) {
  if (!prisma) {
    throw new Error('TOTP authentication requires Prisma.');
  }

  const userCodeLimiter = createFailureRateLimiter({
    maxFailures: rateLimits.userMaxFailures ?? 5,
    windowMs: rateLimits.windowMs,
    blockMs: rateLimits.blockMs,
  });

  const ipCodeLimiter = createFailureRateLimiter({
    maxFailures: rateLimits.ipMaxFailures ?? 20,
    windowMs: rateLimits.windowMs,
    blockMs: rateLimits.blockMs,
  });

  function clientAddress(request) {
    return request.ip ?? request.socket?.remoteAddress ?? 'unknown';
  }

  function setRetryAfter(response, seconds) {
    response.setHeader(
      'Retry-After',
      String(Math.max(1, Math.ceil(seconds))),
    );
  }

  async function requirePasswordAccount(request, response, next) {
    let user;

    try {
      user = await prisma.user.findUnique({
        where: {
          id: request.user.id,
        },
        select: {
          id: true,
          email: true,
          passwordHash: true,
          status: true,
          deletedAt: true,
          totp: {
            select: {
              enabled: true,
            },
          },
        },
      });
    } catch {
      next(new TotpServiceUnavailableError());
      return null;
    }

    if (
      user === null ||
      user.status !== 'ACTIVE' ||
      user.deletedAt !== null
    ) {
      next(new InvalidCredentialsError());
      return null;
    }

    if (typeof user.passwordHash !== 'string') {
      next(new PasswordNotSetError());
      return null;
    }

    return user;
  }

  async function verifyCurrentPassword(
    request,
    response,
    next,
    user,
    password,
    eventType,
  ) {
    const verified = await passwordMatches(
      user.passwordHash,
      password,
    );

    if (!verified) {
      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: user.id,
        sessionId: request.session.id,
        eventType,
        authMethod: request.session.authMethod,
        outcome: 'DENIED',
        reasonCode: 'INVALID_CURRENT_PASSWORD',
      });

      next(new InvalidCurrentPasswordError());
      return false;
    }

    return true;
  }

  async function enroll(request, response, next) {
    let currentPassword;

    try {
      const body = requireExactProperties(request.body, [
        'currentPassword',
      ]);

      currentPassword = requireLoginPassword(body.currentPassword);
    } catch (error) {
      next(error);
      return;
    }

    const user = await requirePasswordAccount(
      request,
      response,
      next,
    );

    if (user === null) {
      return;
    }

    if (user.totp?.enabled === true) {
      next(new TotpAlreadyEnabledError());
      return;
    }

    if (
      !(await verifyCurrentPassword(
        request,
        response,
        next,
        user,
        currentPassword,
        'TOTP_ENROLLMENT_STARTED',
      ))
    ) {
      return;
    }

    const secret = generateTotpSecret();
    let encrypted;
    let encryptedAt;

    try {
      encrypted = encryptTotpSecret(
        secret,
        config.totp.encryptionKey,
      );
      encryptedAt = new Date(
        Date.now() + config.totp.enrollmentTtlMs,
      );
    } catch {
      next(new TotpServiceUnavailableError());
      return;
    }

    try {
      await prisma.$transaction(async (transaction) => {
        const users = await transaction.$queryRaw`
          SELECT "id"
          FROM "users"
          WHERE "id" = CAST(${user.id} AS UUID)
          FOR UPDATE
        `;

        if (users.length !== 1) {
          throw new Error('USER_NOT_ELIGIBLE');
        }

        const existing =
          await transaction.totpCredential.findUnique({
            where: {
              userId: user.id,
            },
            select: {
              enabled: true,
            },
          });

        if (existing?.enabled === true) {
          throw new Error('TOTP_ALREADY_ENABLED');
        }

        await transaction.totpCredential.upsert({
          where: {
            userId: user.id,
          },
          create: {
            userId: user.id,
            secretCiphertext: encrypted.ciphertext,
            nonce: encrypted.nonce,
            authTag: encrypted.authTag,
            keyVersion: config.totp.encryptionKeyVersion,
            enabled: false,
            confirmedAt: null,
            pendingExpiresAt: encryptedAt,
            lastUsedStep: null,
          },
          update: {
            secretCiphertext: encrypted.ciphertext,
            nonce: encrypted.nonce,
            authTag: encrypted.authTag,
            keyVersion: config.totp.encryptionKeyVersion,
            enabled: false,
            confirmedAt: null,
            pendingExpiresAt: encryptedAt,
            lastUsedStep: null,
          },
        });

        await transaction.securityEvent.create({
          data: {
            userId: user.id,
            sessionId: request.session.id,
            eventType: 'TOTP_ENROLLMENT_STARTED',
            authMethod: request.session.authMethod,
            outcome: 'SUCCESS',
            reasonCode: 'ENROLLMENT_READY',
          },
        });
      });
    } catch (error) {
      next(
        error?.message === 'TOTP_ALREADY_ENABLED'
          ? new TotpAlreadyEnabledError()
          : new TotpServiceUnavailableError(),
      );
      return;
    }

    let provisioningUri;
    let qrCodeDataUrl;

    try {
      provisioningUri = buildTotpProvisioningUri({
        issuer: config.totp.issuer,
        email: user.email,
        secret,
      });
      qrCodeDataUrl = await QRCode.toDataURL(provisioningUri, {
        errorCorrectionLevel: 'M',
        margin: 4,
        width: 512,
        color: {
          dark: '#000000ff',
          light: '#ffffffff',
        },
      });
    } catch {
      next(new TotpServiceUnavailableError());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      status: 'pending',
      secret,
      otpauthUri: provisioningUri,
      qrCodeDataUrl,
      expiresAt: encryptedAt.toISOString(),
    });
  }

  async function confirm(request, response, next) {
    let code;

    try {
      const body = requireExactProperties(request.body, ['code']);
      code = requireSixDigitCode(body.code);
    } catch (error) {
      next(error);
      return;
    }

    const now = new Date();
    let credential;

    try {
      credential = await prisma.totpCredential.findUnique({
        where: {
          userId: request.user.id,
        },
        select: {
          id: true,
          enabled: true,
          secretCiphertext: true,
          nonce: true,
          authTag: true,
          keyVersion: true,
          pendingExpiresAt: true,
          lastUsedStep: true,
        },
      });
    } catch {
      next(new TotpServiceUnavailableError());
      return;
    }

    if (credential === null || credential.enabled) {
      next(
        credential?.enabled === true
          ? new TotpAlreadyEnabledError()
          : new TotpNotPendingError(),
      );
      return;
    }

    if (
      credential.pendingExpiresAt === null ||
      credential.pendingExpiresAt.getTime() <= now.getTime()
    ) {
      try {
        await prisma.totpCredential.deleteMany({
          where: {
            id: credential.id,
            enabled: false,
          },
        });
      } catch {
        // Expired rows are harmless if cleanup fails.
      }

      next(new TotpEnrollmentExpiredError());
      return;
    }

    let secret;

    try {
      secret = decryptCredentialSecret(config, credential);
    } catch (error) {
      next(error);
      return;
    }

    const verification = verifyTotpCode(secret, code, {
      timestamp: now.getTime(),
      lastUsedStep: credential.lastUsedStep,
    });

    if (!verification.valid) {
      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: request.user.id,
        sessionId: request.session.id,
        eventType: 'TOTP_VERIFICATION_FAILED',
        authMethod: request.session.authMethod,
        outcome: 'DENIED',
        reasonCode: verification.reason,
      });

      next(new InvalidTotpCodeError());
      return;
    }

    const recoveryCodes = generateRecoveryCodes(
      config.totp.recoveryCodeCount,
    );
    const codeRows = recoveryCodes.map((recoveryCode) => ({
      userId: request.user.id,
      codeHash: hashRecoveryCode(
        recoveryCode,
        config.totp.recoveryPepper,
      ),
    }));
    const step = BigInt(verification.step);

    let enabledAt;

    try {
      enabledAt = await prisma.$transaction(async (transaction) => {
        const updated =
          await transaction.totpCredential.updateMany({
            where: {
              id: credential.id,
              userId: request.user.id,
              enabled: false,
              pendingExpiresAt: { gt: now },
              OR: [
                { lastUsedStep: null },
                { lastUsedStep: { lt: step } },
              ],
            },
            data: {
              enabled: true,
              confirmedAt: now,
              pendingExpiresAt: null,
              lastUsedStep: step,
            },
          });

        if (updated.count !== 1) {
          throw new Error('ENROLLMENT_CONFLICT');
        }

        await transaction.totpRecoveryCode.deleteMany({
          where: {
            userId: request.user.id,
          },
        });

        await transaction.totpRecoveryCode.createMany({
          data: codeRows,
        });

        await transaction.securityEvent.create({
          data: {
            userId: request.user.id,
            sessionId: request.session.id,
            eventType: 'TOTP_ENABLED',
            authMethod: request.session.authMethod,
            outcome: 'SUCCESS',
            reasonCode: 'VERIFICATION_CONFIRMED',
          },
        });

        return now;
      });
    } catch (error) {
      next(
        error?.message === 'ENROLLMENT_CONFLICT'
          ? new TotpNotPendingError()
          : new TotpServiceUnavailableError(),
      );
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      status: 'enabled',
      enabledAt: enabledAt.toISOString(),
      recoveryCodes,
      recoveryCodesRemaining: recoveryCodes.length,
    });
  }

  async function status(request, response, next) {
    let credential;
    let recoveryCodesRemaining = 0;

    try {
      credential = await prisma.totpCredential.findUnique({
        where: {
          userId: request.user.id,
        },
        select: {
          enabled: true,
          confirmedAt: true,
          pendingExpiresAt: true,
        },
      });

      if (credential?.enabled === true) {
        recoveryCodesRemaining =
          await prisma.totpRecoveryCode.count({
            where: {
              userId: request.user.id,
              usedAt: null,
            },
          });
      }
    } catch {
      next(new TotpServiceUnavailableError());
      return;
    }

    const now = new Date();
    const enabled = credential?.enabled === true;
    const pending =
      !enabled &&
      credential?.pendingExpiresAt instanceof Date &&
      credential.pendingExpiresAt.getTime() > now.getTime();

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      enabled,
      pending,
      confirmedAt:
        enabled && credential.confirmedAt instanceof Date
          ? credential.confirmedAt.toISOString()
          : null,
      pendingExpiresAt: pending
        ? credential.pendingExpiresAt.toISOString()
        : null,
      recoveryCodesRemaining,
    });
  }

  async function verifyManagementCode(
    request,
    response,
    next,
    credential,
    code,
  ) {
    const address = clientAddress(request);
    const userLimit = userCodeLimiter.check(request.user.id);
    const ipLimit = ipCodeLimiter.check(address);

    if (userLimit.blocked || ipLimit.blocked) {
      setRetryAfter(
        response,
        Math.max(
          userLimit.retryAfterSeconds,
          ipLimit.retryAfterSeconds,
        ),
      );

      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: request.user.id,
        sessionId: request.session.id,
        eventType: 'TOTP_VERIFICATION_FAILED',
        authMethod: request.session.authMethod,
        outcome: 'DENIED',
        reasonCode: 'TOTP_RATE_LIMITED',
      });

      next(new TotpRateLimitedError());
      return null;
    }

    let secret;

    try {
      secret = decryptCredentialSecret(config, credential);
    } catch (error) {
      next(error);
      return null;
    }

    const verification = verifyTotpCode(secret, code, {
      timestamp: Date.now(),
      lastUsedStep: credential.lastUsedStep,
    });

    if (!verification.valid) {
      userCodeLimiter.recordFailure(request.user.id);
      ipCodeLimiter.recordFailure(address);

      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: request.user.id,
        sessionId: request.session.id,
        eventType: 'TOTP_VERIFICATION_FAILED',
        authMethod: request.session.authMethod,
        outcome: 'DENIED',
        reasonCode: verification.reason,
      });

      next(new InvalidTotpCodeError());
      return null;
    }

    return { step: BigInt(verification.step) };
  }

  async function disable(request, response, next) {
    let currentPassword;
    let code;

    try {
      const body = requireExactProperties(request.body, [
        'currentPassword',
        'code',
        'confirm',
      ]);

      if (body.confirm !== true) {
        throw new ValidationError();
      }

      currentPassword = requireLoginPassword(body.currentPassword);
      code = requireSixDigitCode(body.code);
    } catch (error) {
      next(error);
      return;
    }

    const user = await requirePasswordAccount(
      request,
      response,
      next,
    );

    if (user === null) {
      return;
    }

    if (user.totp?.enabled !== true) {
      next(new TotpNotEnabledError());
      return;
    }

    if (
      !(await verifyCurrentPassword(
        request,
        response,
        next,
        user,
        currentPassword,
        'TOTP_DISABLED',
      ))
    ) {
      return;
    }

    let credential;

    try {
      credential = await prisma.totpCredential.findUnique({
        where: {
          userId: user.id,
        },
        select: {
          id: true,
          enabled: true,
          secretCiphertext: true,
          nonce: true,
          authTag: true,
          keyVersion: true,
          lastUsedStep: true,
        },
      });
    } catch {
      next(new TotpServiceUnavailableError());
      return;
    }

    if (credential === null || !credential.enabled) {
      next(new TotpNotEnabledError());
      return;
    }

    const verified = await verifyManagementCode(
      request,
      response,
      next,
      credential,
      code,
    );

    if (verified === null) {
      return;
    }

    try {
      await prisma.$transaction(async (transaction) => {
        const updated =
          await transaction.totpCredential.updateMany({
            where: {
              id: credential.id,
              userId: user.id,
              enabled: true,
              OR: [
                { lastUsedStep: null },
                { lastUsedStep: { lt: verified.step } },
              ],
            },
            data: {
              lastUsedStep: verified.step,
            },
          });

        if (updated.count !== 1) {
          throw new Error('TOTP_CODE_REPLAYED');
        }

        await transaction.totpLoginChallenge.deleteMany({
          where: {
            userId: user.id,
          },
        });

        await transaction.totpRecoveryCode.deleteMany({
          where: {
            userId: user.id,
          },
        });

        await transaction.totpCredential.deleteMany({
          where: {
            id: credential.id,
            userId: user.id,
          },
        });

        // Removing a second factor invalidates other sessions; the session that
        // re-authenticated with password and code stays signed in.
        await revokeOtherSessions(transaction, {
          userId: user.id,
          currentSessionId: request.session.id,
          reasonCode: 'TOTP_DISABLED',
        });

        await transaction.securityEvent.create({
          data: {
            userId: user.id,
            sessionId: request.session.id,
            eventType: 'TOTP_DISABLED',
            authMethod: request.session.authMethod,
            outcome: 'SUCCESS',
            reasonCode: 'USER_DISABLED_TOTP',
          },
        });
      });
    } catch (error) {
      if (error?.message === 'TOTP_CODE_REPLAYED') {
        await recordSecurityEvent(prisma, logger, {
          requestId: request.requestId,
          userId: user.id,
          sessionId: request.session.id,
          eventType: 'TOTP_VERIFICATION_FAILED',
          authMethod: request.session.authMethod,
          outcome: 'DENIED',
          reasonCode: 'TOTP_CODE_REPLAYED',
        });

        next(new InvalidTotpCodeError());
        return;
      }

      next(new TotpServiceUnavailableError());
      return;
    }

    userCodeLimiter.reset(user.id);
    ipCodeLimiter.reset(clientAddress(request));

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({ status: 'disabled' });
  }

  async function regenerateRecoveryCodes(
    request,
    response,
    next,
  ) {
    let currentPassword;
    let code;

    try {
      const body = requireExactProperties(request.body, [
        'currentPassword',
        'code',
      ]);

      currentPassword = requireLoginPassword(body.currentPassword);
      code = requireSixDigitCode(body.code);
    } catch (error) {
      next(error);
      return;
    }

    const user = await requirePasswordAccount(
      request,
      response,
      next,
    );

    if (user === null) {
      return;
    }

    if (user.totp?.enabled !== true) {
      next(new TotpNotEnabledError());
      return;
    }

    if (
      !(await verifyCurrentPassword(
        request,
        response,
        next,
        user,
        currentPassword,
        'RECOVERY_CODES_REGENERATED',
      ))
    ) {
      return;
    }

    let credential;

    try {
      credential = await prisma.totpCredential.findUnique({
        where: {
          userId: user.id,
        },
        select: {
          id: true,
          enabled: true,
          secretCiphertext: true,
          nonce: true,
          authTag: true,
          keyVersion: true,
          lastUsedStep: true,
        },
      });
    } catch {
      next(new TotpServiceUnavailableError());
      return;
    }

    if (credential === null || !credential.enabled) {
      next(new TotpNotEnabledError());
      return;
    }

    const verified = await verifyManagementCode(
      request,
      response,
      next,
      credential,
      code,
    );

    if (verified === null) {
      return;
    }

    const recoveryCodes = generateRecoveryCodes(
      config.totp.recoveryCodeCount,
    );
    const codeRows = recoveryCodes.map((recoveryCode) => ({
      userId: user.id,
      codeHash: hashRecoveryCode(
        recoveryCode,
        config.totp.recoveryPepper,
      ),
    }));

    try {
      await prisma.$transaction(async (transaction) => {
        const updated =
          await transaction.totpCredential.updateMany({
            where: {
              id: credential.id,
              userId: user.id,
              enabled: true,
              OR: [
                { lastUsedStep: null },
                { lastUsedStep: { lt: verified.step } },
              ],
            },
            data: {
              lastUsedStep: verified.step,
            },
          });

        if (updated.count !== 1) {
          throw new Error('TOTP_CODE_REPLAYED');
        }

        await transaction.totpRecoveryCode.deleteMany({
          where: {
            userId: user.id,
          },
        });

        await transaction.totpRecoveryCode.createMany({
          data: codeRows,
        });

        await transaction.securityEvent.create({
          data: {
            userId: user.id,
            sessionId: request.session.id,
            eventType: 'RECOVERY_CODES_REGENERATED',
            authMethod: request.session.authMethod,
            outcome: 'SUCCESS',
            reasonCode: 'USER_REGENERATED_RECOVERY_CODES',
          },
        });
      });
    } catch (error) {
      if (error?.message === 'TOTP_CODE_REPLAYED') {
        await recordSecurityEvent(prisma, logger, {
          requestId: request.requestId,
          userId: user.id,
          sessionId: request.session.id,
          eventType: 'TOTP_VERIFICATION_FAILED',
          authMethod: request.session.authMethod,
          outcome: 'DENIED',
          reasonCode: 'TOTP_CODE_REPLAYED',
        });

        next(new InvalidTotpCodeError());
        return;
      }

      next(new TotpServiceUnavailableError());
      return;
    }

    userCodeLimiter.reset(user.id);
    ipCodeLimiter.reset(clientAddress(request));

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      status: 'regenerated',
      recoveryCodes,
      recoveryCodesRemaining: recoveryCodes.length,
    });
  }

  async function recordChallengeFailure(
    request,
    response,
    challenge,
    reasonCode,
  ) {
    const now = new Date();
    const address = clientAddress(request);

    userCodeLimiter.recordFailure(challenge.userId);
    ipCodeLimiter.recordFailure(address);

    let failedAttempts = challenge.failedAttempts + 1;

    try {
      failedAttempts =
        await prisma.$transaction(async (transaction) => {
          const updated =
            await transaction.totpLoginChallenge.updateMany({
              where: {
                id: challenge.id,
                consumedAt: null,
                expiresAt: { gt: now },
                failedAttempts: {
                  lt: config.totp.maxVerificationAttempts,
                },
              },
              data: {
                failedAttempts: { increment: 1 },
                lastFailedAt: now,
              },
            });

          if (updated.count !== 1) {
            return challenge.failedAttempts;
          }

          const current =
            await transaction.totpLoginChallenge.findUnique({
              where: {
                id: challenge.id,
              },
              select: {
                failedAttempts: true,
              },
            });

          if (current === null) {
            return challenge.failedAttempts;
          }

          if (
            current.failedAttempts >=
            config.totp.maxVerificationAttempts
          ) {
            await transaction.totpLoginChallenge.updateMany({
              where: {
                id: challenge.id,
                consumedAt: null,
              },
              data: {
                consumedAt: now,
              },
            });
          }

          return current.failedAttempts;
        });
    } catch {
      throw new TotpServiceUnavailableError();
    }

    await recordSecurityEvent(prisma, logger, {
      requestId: request.requestId,
      userId: challenge.userId,
      eventType: 'TOTP_VERIFICATION_FAILED',
      authMethod: 'PASSWORD_TOTP',
      outcome: 'DENIED',
      reasonCode:
        failedAttempts >= config.totp.maxVerificationAttempts
          ? 'TOTP_ATTEMPTS_EXCEEDED'
          : reasonCode,
    });

    if (failedAttempts >= config.totp.maxVerificationAttempts) {
      response.setHeader(
        'Set-Cookie',
        clearTotpChallengeCookie(config),
      );
      setRetryAfter(
        response,
        Math.max(
          1,
          (challenge.expiresAt.getTime() - now.getTime()) / 1000,
        ),
      );

      throw new TotpRateLimitedError();
    }

    throw new InvalidTotpCodeError();
  }

  async function completeLogin(request, response, challenge) {
    let created;

    try {
      created = await createSession(prisma, {
        userId: challenge.userId,
        authMethod: 'PASSWORD_TOTP',
      });
    } catch (error) {
      if (error?.message === 'USER_NOT_ELIGIBLE') {
        throw new InvalidCredentialsError();
      }

      throw new DatabaseUnavailableError(
        'Sign-in is temporarily unavailable',
      );
    }

    userCodeLimiter.reset(challenge.userId);
    ipCodeLimiter.reset(clientAddress(request));

    setAuthenticatedCookies(config, response, created);

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      status: 'authenticated',
      user: serializeUser(challenge.user),
      authMethod: 'PASSWORD_TOTP',
    });
  }

  async function verifyLoginCode(request, response, next) {
    if (!csrfTokenMatches(request, config)) {
      await recordCsrfRejection(prisma, logger, {
        userId: null,
        sessionId: null,
        authMethod: null,
        requestId: request.requestId,
      });

      next(new CsrfRejectedError());
      return;
    }

    const token = readChallengeToken(request, config);

    if (token === null) {
      next(new InvalidTotpChallengeError());
      return;
    }

    let challenge;

    try {
      challenge = await prisma.totpLoginChallenge.findUnique({
        where: {
          tokenHash: hashChallengeToken(token),
        },
        select: {
          id: true,
          userId: true,
          expiresAt: true,
          consumedAt: true,
          failedAttempts: true,
          user: {
            select: {
              id: true,
              email: true,
              displayName: true,
              status: true,
              deletedAt: true,
              totp: {
                select: {
                  id: true,
                  enabled: true,
                  secretCiphertext: true,
                  nonce: true,
                  authTag: true,
                  keyVersion: true,
                  lastUsedStep: true,
                },
              },
            },
          },
        },
      });
    } catch {
      next(new TotpServiceUnavailableError());
      return;
    }

    const now = new Date();
    const eligible =
      challenge !== null &&
      challenge.consumedAt === null &&
      challenge.expiresAt.getTime() > now.getTime() &&
      challenge.user.status === 'ACTIVE' &&
      challenge.user.deletedAt === null &&
      challenge.user.totp?.enabled === true;

    if (!eligible) {
      response.setHeader(
        'Set-Cookie',
        clearTotpChallengeCookie(config),
      );
      next(new InvalidTotpChallengeError());
      return;
    }

    const address = clientAddress(request);

    if (
      challenge.failedAttempts >=
      config.totp.maxVerificationAttempts
    ) {
      response.setHeader(
        'Set-Cookie',
        clearTotpChallengeCookie(config),
      );
      setRetryAfter(
        response,
        (challenge.expiresAt.getTime() - now.getTime()) / 1000,
      );

      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: challenge.userId,
        eventType: 'TOTP_VERIFICATION_FAILED',
        authMethod: 'PASSWORD_TOTP',
        outcome: 'DENIED',
        reasonCode: 'TOTP_ATTEMPTS_EXCEEDED',
      });

      next(new TotpRateLimitedError());
      return;
    }

    const userLimit = userCodeLimiter.check(challenge.userId);
    const ipLimit = ipCodeLimiter.check(address);

    if (userLimit.blocked || ipLimit.blocked) {
      setRetryAfter(
        response,
        Math.max(
          userLimit.retryAfterSeconds,
          ipLimit.retryAfterSeconds,
        ),
      );

      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: challenge.userId,
        eventType: 'TOTP_VERIFICATION_FAILED',
        authMethod: 'PASSWORD_TOTP',
        outcome: 'DENIED',
        reasonCode: 'TOTP_RATE_LIMITED',
      });

      next(new TotpRateLimitedError());
      return;
    }

    let body;

    try {
      body = requireExactProperties(request.body, ['code']);
    } catch (error) {
      next(error);
      return;
    }

    const parsedCode = parseLoginCode(body.code);

    if (parsedCode === null) {
      try {
        await recordChallengeFailure(
          request,
          response,
          challenge,
          'INVALID_TOTP_CODE',
        );
      } catch (error) {
        next(error);
      }

      return;
    }

    if (parsedCode.kind === 'totp') {
      let secret;

      try {
        secret = decryptCredentialSecret(
          config,
          challenge.user.totp,
        );
      } catch (error) {
        next(error);
        return;
      }

      const verification = verifyTotpCode(
        secret,
        parsedCode.value,
        {
          timestamp: now.getTime(),
          lastUsedStep: challenge.user.totp.lastUsedStep,
        },
      );

      if (!verification.valid) {
        try {
          await recordChallengeFailure(
            request,
            response,
            challenge,
            verification.reason,
          );
        } catch (error) {
          next(error);
        }

        return;
      }

      const step = BigInt(verification.step);
      let consumed;

      try {
        consumed = await prisma.$transaction(
          async (transaction) => {
            const updated =
              await transaction.totpCredential.updateMany({
                where: {
                  id: challenge.user.totp.id,
                  userId: challenge.userId,
                  enabled: true,
                  OR: [
                    { lastUsedStep: null },
                    { lastUsedStep: { lt: step } },
                  ],
                },
                data: {
                  lastUsedStep: step,
                },
              });

            if (updated.count !== 1) {
              throw new Error('TOTP_CODE_REPLAYED');
            }

            const challengeUpdated =
              await transaction.totpLoginChallenge.updateMany({
                where: {
                  id: challenge.id,
                  consumedAt: null,
                  expiresAt: { gt: now },
                  failedAttempts: {
                    lt: config.totp.maxVerificationAttempts,
                  },
                },
                data: {
                  consumedAt: now,
                },
              });

            if (challengeUpdated.count !== 1) {
              throw new Error('TOTP_CHALLENGE_CONSUMED');
            }

            await transaction.securityEvent.create({
              data: {
                userId: challenge.userId,
                eventType: 'TOTP_VERIFICATION_SUCCEEDED',
                authMethod: 'PASSWORD_TOTP',
                outcome: 'SUCCESS',
                reasonCode: 'TOTP_CODE_VERIFIED',
              },
            });

            return true;
          },
        );
      } catch (error) {
        if (error?.message === 'TOTP_CODE_REPLAYED') {
          try {
            await recordChallengeFailure(
              request,
              response,
              challenge,
              'TOTP_CODE_REPLAYED',
            );
          } catch (failureError) {
            next(failureError);
          }

          return;
        }

        next(
          error?.message === 'TOTP_CHALLENGE_CONSUMED'
            ? new InvalidTotpChallengeError()
            : new TotpServiceUnavailableError(),
        );
        return;
      }

      if (!consumed) {
        next(new InvalidTotpChallengeError());
        return;
      }

      try {
        await completeLogin(request, response, challenge);
      } catch (error) {
        next(error);
      }

      return;
    }

    const codeHash = hashRecoveryCode(
      parsedCode.value,
      config.totp.recoveryPepper,
    );

    if (codeHash === null) {
      next(new InvalidTotpCodeError());
      return;
    }

    try {
      await prisma.$transaction(async (transaction) => {
        const used =
          await transaction.totpRecoveryCode.updateMany({
            where: {
              userId: challenge.userId,
              codeHash,
              usedAt: null,
            },
            data: {
              usedAt: now,
            },
          });

        if (used.count !== 1) {
          throw new Error('RECOVERY_CODE_INVALID');
        }

        const challengeUpdated =
          await transaction.totpLoginChallenge.updateMany({
            where: {
              id: challenge.id,
              consumedAt: null,
              expiresAt: { gt: now },
              failedAttempts: {
                lt: config.totp.maxVerificationAttempts,
              },
            },
            data: {
              consumedAt: now,
            },
          });

        if (challengeUpdated.count !== 1) {
          throw new Error('TOTP_CHALLENGE_CONSUMED');
        }

        await transaction.securityEvent.create({
          data: {
            userId: challenge.userId,
            eventType: 'RECOVERY_CODE_USED',
            authMethod: 'PASSWORD_TOTP',
            outcome: 'SUCCESS',
            reasonCode: 'RECOVERY_CODE_VERIFIED',
          },
        });
      });
    } catch (error) {
      if (error?.message === 'RECOVERY_CODE_INVALID') {
        try {
          await recordChallengeFailure(
            request,
            response,
            challenge,
            'RECOVERY_CODE_INVALID',
          );
        } catch (failureError) {
          next(failureError);
        }

        return;
      }

      next(
        error?.message === 'TOTP_CHALLENGE_CONSUMED'
          ? new InvalidTotpChallengeError()
          : new TotpServiceUnavailableError(),
      );
      return;
    }

    try {
      await completeLogin(request, response, challenge);
    } catch (error) {
      next(error);
    }
  }

  return {
    confirm,
    disable,
    enroll,
    regenerateRecoveryCodes,
    status,
    verifyLoginCode,
  };
}
