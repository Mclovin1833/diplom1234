import {
  clearSessionCookie,
  validateSession,
  validateSessionToken,
} from './session.js';

import {
  clearCsrfCookie,
  createCsrfCookie,
  csrfTokenMatches,
  generateCsrfToken,
  readCsrfToken,
  recordCsrfRejection,
} from './csrf.js';

import { parseCookieHeader } from '../security/cookies.js';

import {
  CsrfRejectedError,
  DatabaseUnavailableError,
  NotFoundError,
  ValidationError,
} from '../security/errors.js';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function toIsoString(value) {
  return new Date(value).toISOString();
}

function serializeSession(session, currentSessionId) {
  return {
    id: session.id,
    authMethod: session.authMethod,
    createdAt: toIsoString(session.createdAt),
    lastSeenAt: toIsoString(session.lastSeenAt),
    idleExpiresAt: toIsoString(session.idleExpiresAt),
    expiresAt: toIsoString(session.expiresAt),
    current: session.id === currentSessionId,
  };
}

function readSessionToken(request, config) {
  const cookies = parseCookieHeader(request.headers.cookie);
  const token = cookies[config.cookie.name];

  return typeof token === 'string' ? token : null;
}

function createRevocationEventData(request, sessionId) {
  return {
    userId: request.user.id,
    sessionId,
    eventType: 'SESSION_REVOKED',
    authMethod: request.session.authMethod,
    outcome: 'SUCCESS',
    reasonCode: 'USER_REVOKED_SESSION',
  };
}

function sessionManagementUnavailable() {
  return new DatabaseUnavailableError(
    'Session management is temporarily unavailable',
  );
}

export function createSessionManagementHandlers(
  config,
  { logger = console, prisma } = {},
) {
  if (!prisma) {
    throw new Error('Session management requires Prisma.');
  }

  async function csrfToken(request, response) {
    let token = readCsrfToken(request, config);

    if (!token) {
      token = generateCsrfToken();
    }

    response.setHeader(
      'Set-Cookie',
      createCsrfCookie(config, token, request.session.expiresAt),
    );
    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({ csrfToken: token });
  }

  async function list(request, response, next) {
    const now = new Date();
    let sessions;

    try {
      sessions = await prisma.session.findMany({
        where: {
          userId: request.user.id,
          revokedAt: null,
          expiresAt: { gt: now },
          idleExpiresAt: { gt: now },
          user: {
            status: 'ACTIVE',
            deletedAt: null,
          },
        },
        select: {
          id: true,
          authMethod: true,
          createdAt: true,
          lastSeenAt: true,
          idleExpiresAt: true,
          expiresAt: true,
        },
        orderBy: {
          lastSeenAt: 'desc',
        },
      });
    } catch {
      next(sessionManagementUnavailable());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      sessions: sessions.map((session) =>
        serializeSession(session, request.session.id),
      ),
    });
  }

  async function revokeOne(request, response, next) {
    const sessionId = request.params.id;

    if (
      typeof sessionId !== 'string' ||
      !UUID_PATTERN.test(sessionId)
    ) {
      next(new ValidationError());
      return;
    }

    const now = new Date();
    let revoked;

    try {
      revoked = await prisma.$transaction(async (transaction) => {
        const result = await transaction.session.updateMany({
          where: {
            id: sessionId,
            userId: request.user.id,
            revokedAt: null,
            expiresAt: { gt: now },
            idleExpiresAt: { gt: now },
          },
          data: {
            revokedAt: now,
            revocationReason: 'SECURITY_EVENT',
          },
        });

        if (result.count !== 1) {
          return false;
        }

        await transaction.securityEvent.create({
          data: createRevocationEventData(request, sessionId),
        });

        return true;
      });
    } catch {
      next(sessionManagementUnavailable());
      return;
    }

    if (!revoked) {
      next(new NotFoundError());
      return;
    }

    if (sessionId === request.session.id) {
      response.setHeader('Set-Cookie', [
        clearSessionCookie(config),
        clearCsrfCookie(config),
      ]);
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      status: 'revoked',
      sessionId,
    });
  }

  async function revokeOthers(request, response, next) {
    const now = new Date();
    let revokedCount;

    try {
      revokedCount = await prisma.$transaction(async (transaction) => {
        const targets = await transaction.session.findMany({
          where: {
            userId: request.user.id,
            id: { not: request.session.id },
            revokedAt: null,
            expiresAt: { gt: now },
            idleExpiresAt: { gt: now },
          },
          select: {
            id: true,
          },
        });

        let count = 0;

        for (const target of targets) {
          const result = await transaction.session.updateMany({
            where: {
              id: target.id,
              userId: request.user.id,
              revokedAt: null,
              expiresAt: { gt: now },
              idleExpiresAt: { gt: now },
            },
            data: {
              revokedAt: now,
              revocationReason: 'SECURITY_EVENT',
            },
          });

          if (result.count === 1) {
            count += 1;

            await transaction.securityEvent.create({
              data: createRevocationEventData(request, target.id),
            });
          }
        }

        return count;
      });
    } catch {
      next(sessionManagementUnavailable());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      status: 'revoked',
      count: revokedCount,
    });
  }

  async function logout(request, response, next) {
    const token = readSessionToken(request, config);
    let session = null;

    if (token === null) {
      response.setHeader('Cache-Control', 'no-store');
      response.status(204).end();
      return;
    }

    if (validateSessionToken(token)) {
      try {
        session = await validateSession(prisma, token);
      } catch {
        next(sessionManagementUnavailable());
        return;
      }
    }

    if (session) {
      if (!csrfTokenMatches(request, config)) {
        await recordCsrfRejection(prisma, logger, {
          userId: session.userId,
          sessionId: session.id,
          authMethod: session.authMethod,
          requestId: request.requestId,
        });

        next(new CsrfRejectedError());
        return;
      }

      const now = new Date();

      try {
        await prisma.$transaction(async (transaction) => {
          const result = await transaction.session.updateMany({
            where: {
              id: session.id,
              revokedAt: null,
            },
            data: {
              revokedAt: now,
              revocationReason: 'LOGOUT',
            },
          });

          if (result.count === 1) {
            await transaction.securityEvent.create({
              data: {
                userId: session.userId,
                sessionId: session.id,
                eventType: 'LOGOUT_SUCCEEDED',
                authMethod: session.authMethod,
                outcome: 'SUCCESS',
                reasonCode: 'USER_LOGOUT',
              },
            });
          }
        });
      } catch {
        next(sessionManagementUnavailable());
        return;
      }
    }

    response.setHeader('Set-Cookie', [
      clearSessionCookie(config),
      clearCsrfCookie(config),
    ]);
    response.setHeader('Cache-Control', 'no-store');
    response.status(204).end();
  }

  return {
    csrfToken,
    list,
    logout,
    revokeOne,
    revokeOthers,
  };
}
