import {
  createSession,
  createSessionCookie,
  revokeOtherSessions,
} from './session.js';

import {
  createCsrfCookie,
  generateCsrfToken,
} from './csrf.js';

import {
  createTotpChallengeCookie,
  createTotpLoginChallenge,
} from './totp.js';

import { recordSecurityEvent } from './audit.js';
import { isEmailUniqueViolation } from './registration.js';
import { createFailureRateLimiter } from './rate-limit.js';

import {
  DUMMY_PASSWORD_HASH,
  hashPassword,
  passwordMatches,
  requireExactProperties,
  requireLoginPassword,
  validateNewPassword,
} from './password-hash.js';

import { normalizeEmail } from '../security/validation.js';

import {
  AuthRateLimitedError,
  DatabaseUnavailableError,
  InvalidCredentialsError,
  InvalidCurrentPasswordError,
  PasswordChangeConflictError,
  PasswordNotSetError,
} from '../security/errors.js';

const GENERIC_REGISTRATION_MESSAGE =
  'Registration request accepted. If this email can be used, the account is ready to sign in.';

function setAuthenticatedCookies(config, response, created) {
  response.setHeader(
    'Set-Cookie',
    [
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
    ],
  );
}

export function createPasswordAuthHandlers(
  config,
  {
    logger = console,
    prisma,
    rateLimits = {},
  } = {},
) {
  if (!prisma) {
    throw new Error('Password authentication requires Prisma.');
  }

  const emailLimiter = createFailureRateLimiter({
    maxFailures: rateLimits.emailMaxFailures ?? 5,
    windowMs: rateLimits.windowMs,
    blockMs: rateLimits.blockMs,
  });

  const ipLimiter = createFailureRateLimiter({
    maxFailures: rateLimits.ipMaxFailures ?? 20,
    windowMs: rateLimits.windowMs,
    blockMs: rateLimits.blockMs,
  });

  async function register(request, response, next) {
    let email;
    let passwordHash;

    try {
      const body = requireExactProperties(request.body, [
        'email',
        'password',
      ]);

      email = normalizeEmail(body.email);
      const password = validateNewPassword(body.password);
      passwordHash = await hashPassword(password);
    } catch (error) {
      next(error);
      return;
    }

    try {
      await prisma.$transaction(async (transaction) => {
        const created = await transaction.user.create({
          data: {
            email,
            passwordHash,
          },
          select: {
            id: true,
            email: true,
            status: true,
            createdAt: true,
          },
        });

        await transaction.securityEvent.create({
          data: {
            userId: created.id,
            eventType: 'USER_REGISTERED',
            outcome: 'SUCCESS',
          },
        });
      });
    } catch (error) {
      // Duplicate emails return the same generic response as new accounts so
      // registration cannot be used to enumerate existing accounts.
      if (!isEmailUniqueViolation(error)) {
        next(
          new DatabaseUnavailableError(
            'Account registration is temporarily unavailable',
          ),
        );
        return;
      }
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(202).json({
      status: 'accepted',
      message: GENERIC_REGISTRATION_MESSAGE,
    });
  }

  async function login(request, response, next) {
    let email;
    let password;

    try {
      const body = requireExactProperties(request.body, [
        'email',
        'password',
      ]);

      email = normalizeEmail(body.email);
      password = requireLoginPassword(body.password);
    } catch (error) {
      next(error);
      return;
    }

    const clientAddress =
      request.ip ?? request.socket?.remoteAddress ?? 'unknown';

    const emailLimit = emailLimiter.check(email);
    const ipLimit = ipLimiter.check(clientAddress);

    if (emailLimit.blocked || ipLimit.blocked) {
      response.setHeader(
        'Retry-After',
        String(
          Math.max(
            emailLimit.retryAfterSeconds,
            ipLimit.retryAfterSeconds,
          ),
        ),
      );

      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: null,
        eventType: 'AUTH_RATE_LIMITED',
        authMethod: 'PASSWORD',
        outcome: 'DENIED',
        reasonCode: 'LOGIN_RATE_LIMITED',
      });

      next(new AuthRateLimitedError());
      return;
    }

    let user;

    try {
      user = await prisma.user.findUnique({
        where: {
          email,
        },
        select: {
          id: true,
          email: true,
          displayName: true,
          status: true,
          deletedAt: true,
          passwordHash: true,
          totp: {
            select: {
              enabled: true,
            },
          },
        },
      });
    } catch {
      next(
        new DatabaseUnavailableError(
          'Sign-in is temporarily unavailable',
        ),
      );
      return;
    }

    const eligible =
      user !== null &&
      user.status === 'ACTIVE' &&
      user.deletedAt === null;
    const storedHash =
      typeof user?.passwordHash === 'string'
        ? user.passwordHash
        : DUMMY_PASSWORD_HASH;

    const verified = await passwordMatches(storedHash, password);

    if (
      user === null ||
      !eligible ||
      user.passwordHash === null ||
      !verified
    ) {
      emailLimiter.recordFailure(email);
      ipLimiter.recordFailure(clientAddress);

      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: user?.id ?? null,
        eventType: 'LOGIN_FAILED',
        authMethod: 'PASSWORD',
        outcome: 'FAILURE',
        reasonCode:
          user !== null && !eligible
            ? 'ACCOUNT_INACTIVE'
            : 'INVALID_CREDENTIALS',
      });

      next(new InvalidCredentialsError());
      return;
    }

    if (user.totp?.enabled === true) {
      let challenge;

      try {
        challenge = await createTotpLoginChallenge(
          prisma,
          config,
          user.id,
        );
      } catch {
        next(
          new DatabaseUnavailableError(
            'Sign-in is temporarily unavailable',
          ),
        );
        return;
      }

      const csrfToken = generateCsrfToken();

      emailLimiter.reset(email);
      ipLimiter.reset(clientAddress);

      response.setHeader('Set-Cookie', [
        createTotpChallengeCookie(
          config,
          challenge.token,
          challenge.expiresAt,
        ),
        createCsrfCookie(
          config,
          csrfToken,
          challenge.expiresAt,
        ),
      ]);
      response.setHeader('Cache-Control', 'no-store');

      response.status(200).json({
        status: 'totp-required',
        csrfToken,
        expiresAt: challenge.expiresAt.toISOString(),
      });
      return;
    }

    let created;

    try {
      created = await createSession(prisma, {
        userId: user.id,
        authMethod: 'PASSWORD',
      });
    } catch (error) {
      if (error?.message === 'USER_NOT_ELIGIBLE') {
        emailLimiter.recordFailure(email);
        ipLimiter.recordFailure(clientAddress);

        await recordSecurityEvent(prisma, logger, {
          requestId: request.requestId,
          userId: user.id,
          eventType: 'LOGIN_FAILED',
          authMethod: 'PASSWORD',
          outcome: 'FAILURE',
          reasonCode: 'ACCOUNT_INACTIVE',
        });

        next(new InvalidCredentialsError());
        return;
      }

      next(
        new DatabaseUnavailableError(
          'Sign-in is temporarily unavailable',
        ),
      );
      return;
    }

    emailLimiter.reset(email);
    ipLimiter.reset(clientAddress);

    setAuthenticatedCookies(config, response, created);

    response.setHeader('Cache-Control', 'no-store');

    response.status(200).json({
      status: 'authenticated',
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
      },
      authMethod: 'PASSWORD',
    });
  }

  async function changePassword(request, response, next) {
    let currentPassword;
    let newPassword;

    try {
      const body = requireExactProperties(request.body, [
        'currentPassword',
        'newPassword',
      ]);

      currentPassword = requireLoginPassword(body.currentPassword);
      newPassword = validateNewPassword(body.newPassword);
    } catch (error) {
      next(error);
      return;
    }

    let user;

    try {
      user = await prisma.user.findUnique({
        where: {
          id: request.user.id,
        },
        select: {
          id: true,
          passwordHash: true,
          status: true,
          deletedAt: true,
        },
      });
    } catch {
      next(
        new DatabaseUnavailableError(
          'Password change is temporarily unavailable',
        ),
      );
      return;
    }

    if (
      user === null ||
      user.status !== 'ACTIVE' ||
      user.deletedAt !== null
    ) {
      next(new InvalidCredentialsError());
      return;
    }

    if (typeof user.passwordHash !== 'string') {
      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: user.id,
        sessionId: request.session.id,
        eventType: 'PASSWORD_CHANGED',
        authMethod: request.session.authMethod,
        outcome: 'DENIED',
        reasonCode: 'PASSWORD_NOT_SET',
      });

      next(new PasswordNotSetError());
      return;
    }

    const verified = await passwordMatches(
      user.passwordHash,
      currentPassword,
    );

    if (!verified) {
      await recordSecurityEvent(prisma, logger, {
        requestId: request.requestId,
        userId: user.id,
        sessionId: request.session.id,
        eventType: 'PASSWORD_CHANGED',
        authMethod: request.session.authMethod,
        outcome: 'DENIED',
        reasonCode: 'INVALID_CURRENT_PASSWORD',
      });

      next(new InvalidCurrentPasswordError());
      return;
    }

    const newPasswordHash = await hashPassword(newPassword);

    let result;

    try {
      result = await prisma.$transaction(async (transaction) => {
        const updated = await transaction.user.updateMany({
          where: {
            id: user.id,
            passwordHash: user.passwordHash,
            status: 'ACTIVE',
            deletedAt: null,
          },
          data: {
            passwordHash: newPasswordHash,
          },
        });

        if (updated.count !== 1) {
          return { conflict: true, revokedSessions: 0 };
        }

        const revokedSessions = await revokeOtherSessions(transaction, {
          userId: user.id,
          currentSessionId: request.session.id,
          reasonCode: 'PASSWORD_CHANGED',
        });

        await transaction.securityEvent.create({
          data: {
            userId: user.id,
            sessionId: request.session.id,
            eventType: 'PASSWORD_CHANGED',
            authMethod: request.session.authMethod,
            outcome: 'SUCCESS',
            reasonCode: 'USER_CHANGED_PASSWORD',
          },
        });

        return { conflict: false, revokedSessions };
      });
    } catch {
      next(
        new DatabaseUnavailableError(
          'Password change is temporarily unavailable',
        ),
      );
      return;
    }

    if (result.conflict) {
      next(new PasswordChangeConflictError());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');

    response.status(200).json({
      status: 'password-changed',
      revokedSessions: result.revokedSessions,
    });
  }

  return {
    changePassword,
    login,
    register,
  };
}
