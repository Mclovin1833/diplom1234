
import express from 'express';

import { createPasskeyRegistrationHandlers } from './auth/passkey-registration.js';
import { createPasskeyAuthenticationHandlers } from './auth/passkey-authentication.js';
import { createRegistrationHandler } from './auth/registration.js';
import { createCredentialHandlers } from './auth/credentials.js';
import { createSecurityEventHandlers } from './auth/security-events.js';
import { createSessionManagementHandlers } from './auth/session-management.js';
import { createPasswordAuthHandlers } from './auth/password.js';
import { createTotpAuthHandlers } from './auth/totp.js';
import { createResearchHandlers } from './auth/research.js';
import { requireCsrf } from './auth/csrf.js';

import {
  createErrorHandler,
  DatabaseUnavailableError,
  notFoundHandler,
} from './security/errors.js';

import {
  createSafeRequestLogger,
  requestId,
  requireJsonContentType,
  securityHeaders,
} from './security/middleware.js';

import { requireSession } from './security/session-middleware.js';

import {
  clientAddress,
  createRateLimitMiddleware,
  createRequestRateLimiter,
} from './security/request-rate-limit.js';

import { parseCookieHeader } from './security/cookies.js';

export function createApp(
  config,
  {
    logger = console,
    prisma,
    mailer,
    webauthn,
    rateLimits: rateLimitOverrides = {},
  } = {},
) {
  const app = express();
  const rateLimits = { ...config.rateLimits, ...rateLimitOverrides };
  const rateLimitWindowMs = rateLimits.windowMs;

  function byIp(request) {
    return [[clientAddress(request)]];
  }

  function byIpAndBodyValue(request, field) {
    const value = request.body?.[field];
    const identifier = typeof value === 'string' && value.trim().length > 0
      ? value.trim().toLowerCase()
      : null;

    return identifier === null
      ? [[clientAddress(request)]]
      : [[clientAddress(request)], [identifier]];
  }

  function byIpAndEmail(request) {
    return byIpAndBodyValue(request, 'email');
  }

  function byIpAndCeremony(request) {
    return byIpAndBodyValue(request, 'ceremonyId');
  }

  function byIpAndTotpChallenge(request) {
    const cookies = parseCookieHeader(request.headers.cookie);
    const challenge = cookies[`${config.cookie.name}_totp`];

    return typeof challenge === 'string' && challenge.length > 0
      ? [[clientAddress(request)], [challenge]]
      : [[clientAddress(request)]];
  }

  function byUserAndIp(request) {
    return [
      [clientAddress(request)],
      [request.user?.id ?? 'anonymous'],
    ];
  }

  const registrationLimit = createRateLimitMiddleware(
    createRequestRateLimiter({
      max: rateLimits.registrationMax,
      windowMs: rateLimitWindowMs,
    }),
    { keysForRequest: byIpAndEmail },
  );

  const enrollmentLimit = createRateLimitMiddleware(
    createRequestRateLimiter({
      max: rateLimits.enrollmentMax,
      windowMs: rateLimitWindowMs,
    }),
    { keysForRequest: byIpAndEmail },
  );

  const passkeyOptionsLimit = createRateLimitMiddleware(
    createRequestRateLimiter({
      max: rateLimits.passkeyCeremonyMax,
      windowMs: rateLimitWindowMs,
    }),
    { keysForRequest: byIp },
  );

  const passkeyVerifyLimit = createRateLimitMiddleware(
    createRequestRateLimiter({
      max: rateLimits.passkeyCeremonyMax,
      windowMs: rateLimitWindowMs,
    }),
    { keysForRequest: byIpAndCeremony },
  );

  const passwordLoginLimit = createRateLimitMiddleware(
    createRequestRateLimiter({
      max: rateLimits.passwordLoginMax,
      windowMs: rateLimitWindowMs,
    }),
    { keysForRequest: byIpAndEmail },
  );

  const totpVerifyLimit = createRateLimitMiddleware(
    createRequestRateLimiter({
      max: rateLimits.totpVerifyMax,
      windowMs: rateLimitWindowMs,
    }),
    { keysForRequest: byIpAndTotpChallenge },
  );

  const authenticatedMutationLimit = createRateLimitMiddleware(
    createRequestRateLimiter({
      max: rateLimits.authenticatedMutationMax,
      windowMs: rateLimitWindowMs,
    }),
    { keysForRequest: byUserAndIp },
  );

  const passkey = createPasskeyRegistrationHandlers(config, {
    logger,
    prisma,
    mailer,
    webauthn,
  });

  const passkeyAuthentication =
    createPasskeyAuthenticationHandlers(config, {
      logger,
      prisma,
      webauthn,
    });

  const sessionManagement = createSessionManagementHandlers(config, {
    logger,
    prisma,
  });

  const credentials = createCredentialHandlers(config, {
    logger,
    prisma,
  });

  const securityEvents = createSecurityEventHandlers(config, {
    prisma,
  });

  const passwordAuth = createPasswordAuthHandlers(config, {
    logger,
    prisma,
  });

  const totpAuth = createTotpAuthHandlers(config, {
    logger,
    prisma,
  });

  const research = createResearchHandlers(config, {
    prisma,
  });

  const requireAuthenticatedSession = requireSession(prisma, config);
  const requireCsrfProtection = requireCsrf(config, { logger, prisma });

  app.disable('x-powered-by');

  app.use(requestId);
  app.use(createSafeRequestLogger(logger));
  app.use(securityHeaders(config));
  app.use(requireJsonContentType);
  app.use(express.json({
    limit: config.requestBodyLimitBytes,
    strict: false,
  }));

  app.get('/api/health', (_request, response) => {
    response.status(200).json({ status: 'ok' });
  });

  app.get(
    '/api/auth/me',
    requireAuthenticatedSession,
    async (request, response, next) => {
      let activePasskeyCount;
      let latestSignIn;
      let passwordStatus;

      try {
        [activePasskeyCount, latestSignIn, passwordStatus] =
          await Promise.all([
            prisma.passkeyCredential.count({
              where: {
                userId: request.user.id,
                revokedAt: null,
              },
            }),
            prisma.securityEvent.findFirst({
              where: {
                userId: request.user.id,
                eventType: 'LOGIN_SUCCEEDED',
                outcome: 'SUCCESS',
              },
              select: {
                createdAt: true,
              },
              orderBy: {
                createdAt: 'desc',
              },
            }),
            prisma.user.findUnique({
              where: {
                id: request.user.id,
              },
              select: {
                passwordHash: true,
              },
            }),
          ]);
      } catch {
        next(
          new DatabaseUnavailableError(
            'Account details are temporarily unavailable',
          ),
        );
        return;
      }

      response.setHeader('Cache-Control', 'no-store');

      response.status(200).json({
        authenticated: true,
        user: {
          id: request.user.id,
          email: request.user.email,
          displayName: request.user.displayName,
          status: request.user.status,
        },
        authMethod: request.session.authMethod,
        activePasskeyCount,
        lastSignInAt:
          latestSignIn === null
            ? null
            : latestSignIn.createdAt.toISOString(),
        hasPassword:
          typeof passwordStatus?.passwordHash === 'string',
      });
    },
  );

  app.get(
    '/api/auth/csrf',
    requireAuthenticatedSession,
    sessionManagement.csrfToken,
  );

  app.post('/api/auth/logout', sessionManagement.logout);

  app.get(
    '/api/sessions',
    requireAuthenticatedSession,
    sessionManagement.list,
  );

  app.post(
    '/api/sessions/revoke-others',
    requireAuthenticatedSession,
    authenticatedMutationLimit,
    requireCsrfProtection,
    sessionManagement.revokeOthers,
  );

  app.post(
    '/api/sessions/:id/revoke',
    requireAuthenticatedSession,
    authenticatedMutationLimit,
    requireCsrfProtection,
    sessionManagement.revokeOne,
  );

  app.get(
    '/api/credentials',
    requireAuthenticatedSession,
    credentials.list,
  );

  app.patch(
    '/api/credentials/:id',
    requireAuthenticatedSession,
    authenticatedMutationLimit,
    requireCsrfProtection,
    credentials.rename,
  );

  app.delete(
    '/api/credentials/:id',
    requireAuthenticatedSession,
    authenticatedMutationLimit,
    requireCsrfProtection,
    credentials.revoke,
  );

  app.get(
    '/api/security-events',
    requireAuthenticatedSession,
    securityEvents.list,
  );

  app.get(
    '/api/research/experiments',
    requireAuthenticatedSession,
    research.listExperiments,
  );

  app.post(
    '/api/research/experiments',
    requireAuthenticatedSession,
    requireCsrfProtection,
    research.createExperiment,
  );

  app.post(
    '/api/research/experiments/:experimentId/attempts',
    requireAuthenticatedSession,
    requireCsrfProtection,
    research.recordAttempt,
  );

  app.get(
    '/api/research/summary',
    requireAuthenticatedSession,
    research.summary,
  );

  app.get(
    '/api/research/attempts',
    requireAuthenticatedSession,
    research.listAttempts,
  );

  app.get(
    '/api/research/export.csv',
    requireAuthenticatedSession,
    research.exportCsv,
  );

  app.post(
    '/api/auth/password/register',
    registrationLimit,
    passwordAuth.register,
  );

  app.post(
    '/api/auth/password/login',
    passwordLoginLimit,
    passwordAuth.login,
  );

  app.post(
    '/api/auth/password/change',
    requireAuthenticatedSession,
    authenticatedMutationLimit,
    requireCsrfProtection,
    passwordAuth.changePassword,
  );

  app.post(
    '/api/auth/password/totp/verify',
    totpVerifyLimit,
    totpAuth.verifyLoginCode,
  );

  app.get(
    '/api/auth/totp/status',
    requireAuthenticatedSession,
    totpAuth.status,
  );

  app.post(
    '/api/auth/totp/enroll',
    requireAuthenticatedSession,
    authenticatedMutationLimit,
    requireCsrfProtection,
    totpAuth.enroll,
  );

  app.post(
    '/api/auth/totp/confirm',
    requireAuthenticatedSession,
    authenticatedMutationLimit,
    requireCsrfProtection,
    totpAuth.confirm,
  );

  app.delete(
    '/api/auth/totp',
    requireAuthenticatedSession,
    authenticatedMutationLimit,
    requireCsrfProtection,
    totpAuth.disable,
  );

  app.post(
    '/api/auth/totp/recovery-codes/regenerate',
    requireAuthenticatedSession,
    authenticatedMutationLimit,
    requireCsrfProtection,
    totpAuth.regenerateRecoveryCodes,
  );

  app.post(
    '/api/auth/register',
    registrationLimit,
    createRegistrationHandler(prisma),
  );

  app.post(
    '/api/auth/passkey/enrollment-links',
    enrollmentLimit,
    passkey.enrollmentLinks,
  );

  app.post(
    '/api/auth/passkey/registration/options',
    passkeyOptionsLimit,
    passkey.registrationOptions,
  );

  app.post(
    '/api/auth/passkey/registration/verify',
    passkeyVerifyLimit,
    passkey.registrationVerify,
  );

  app.post(
    '/api/auth/passkey/login/options',
    passkeyOptionsLimit,
    passkeyAuthentication.loginOptions,
  );

  app.post(
    '/api/auth/passkey/login/verify',
    passkeyVerifyLimit,
    passkeyAuthentication.loginVerify,
  );

  app.use(notFoundHandler);
  app.use(createErrorHandler({ logger }));

  return app;
}
