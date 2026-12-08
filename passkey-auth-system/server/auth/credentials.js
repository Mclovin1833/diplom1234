import {
  DatabaseUnavailableError,
  HttpError,
  LastCredentialError,
  NotFoundError,
  ValidationError,
} from '../security/errors.js';

import {
  assertPlainObject,
  requireString,
} from '../security/validation.js';

import { revokeOtherSessions } from './session.js';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const DEFAULT_CREDENTIAL_NAME = 'Passkey';

const credentialSelect = {
  id: true,
  label: true,
  deviceType: true,
  authenticatorAttachment: true,
  createdAt: true,
  lastUsedAt: true,
  revokedAt: true,
};

function toIsoString(value) {
  return value === null ? null : new Date(value).toISOString();
}

function serializeCredential(credential) {
  return {
    id: credential.id,
    name: credential.label?.trim() || DEFAULT_CREDENTIAL_NAME,
    deviceType: credential.deviceType,
    attachment: credential.authenticatorAttachment,
    status: credential.revokedAt === null ? 'ACTIVE' : 'REVOKED',
    createdAt: toIsoString(credential.createdAt),
    lastUsedAt: toIsoString(credential.lastUsedAt),
    revokedAt: toIsoString(credential.revokedAt),
  };
}

function requireCredentialId(value) {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value)) {
    throw new ValidationError();
  }

  return value;
}

function credentialsUnavailable() {
  return new DatabaseUnavailableError(
    'Credential management is temporarily unavailable',
  );
}

export function createCredentialHandlers(
  _config,
  { logger = console, prisma } = {},
) {
  if (!prisma) {
    throw new Error('Credential management requires Prisma.');
  }

  async function list(request, response, next) {
    let credentials;

    try {
      credentials = await prisma.passkeyCredential.findMany({
        where: {
          userId: request.user.id,
        },
        select: credentialSelect,
        orderBy: {
          createdAt: 'desc',
        },
      });
    } catch {
      next(credentialsUnavailable());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      credentials: credentials.map(serializeCredential),
    });
  }

  async function rename(request, response, next) {
    let credentialId;
    let name;

    try {
      credentialId = requireCredentialId(request.params.id);

      const body = assertPlainObject(request.body);

      if (Object.keys(body).length !== 1 || !Object.hasOwn(body, 'name')) {
        throw new ValidationError();
      }

      name = requireString(body.name, { maxLength: 100 });
    } catch (error) {
      next(error);
      return;
    }

    let credential;

    try {
      const updated = await prisma.passkeyCredential.updateMany({
        where: {
          id: credentialId,
          userId: request.user.id,
        },
        data: {
          label: name,
        },
      });

      if (updated.count !== 1) {
        next(new NotFoundError());
        return;
      }

      credential = await prisma.passkeyCredential.findFirst({
        where: {
          id: credentialId,
          userId: request.user.id,
        },
        select: credentialSelect,
      });
    } catch {
      next(credentialsUnavailable());
      return;
    }

    if (!credential) {
      next(new NotFoundError());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      credential: serializeCredential(credential),
    });
  }

  async function revoke(request, response, next) {
    let credentialId;

    try {
      credentialId = requireCredentialId(request.params.id);
    } catch (error) {
      next(error);
      return;
    }

    let revoked = false;

    try {
      revoked = await prisma.$transaction(async (transaction) => {
        const locked = await transaction.$queryRaw`
          SELECT "id"
          FROM "users"
          WHERE "id" = CAST(${request.user.id} AS UUID)
            AND "status" = 'ACTIVE'
            AND "deleted_at" IS NULL
          FOR UPDATE
        `;

        if (locked.length !== 1) {
          throw new NotFoundError();
        }

        const target = await transaction.passkeyCredential.findFirst({
          where: {
            id: credentialId,
            userId: request.user.id,
            revokedAt: null,
          },
          select: {
            id: true,
          },
        });

        if (!target) {
          return false;
        }

        const activeCount = await transaction.passkeyCredential.count({
          where: {
            userId: request.user.id,
            revokedAt: null,
          },
        });

        if (activeCount <= 1) {
          throw new LastCredentialError();
        }

        const now = new Date();

        const updated = await transaction.passkeyCredential.updateMany({
          where: {
            id: credentialId,
            userId: request.user.id,
            revokedAt: null,
          },
          data: {
            revokedAt: now,
          },
        });

        if (updated.count !== 1) {
          return false;
        }

        // Revoking an authenticator invalidates sessions that may still rely on
        // it; the session performing this CSRF-protected action stays signed in.
        await revokeOtherSessions(transaction, {
          userId: request.user.id,
          currentSessionId: request.session.id,
          reasonCode: 'PASSKEY_REVOKED',
        });

        await transaction.securityEvent.create({
          data: {
            userId: request.user.id,
            sessionId: request.session.id,
            eventType: 'PASSKEY_REVOKED',
            authMethod: request.session.authMethod,
            outcome: 'SUCCESS',
            reasonCode: 'USER_REVOKED_PASSKEY',
          },
        });

        return true;
      });
    } catch (error) {
      next(error instanceof HttpError ? error : credentialsUnavailable());
      return;
    }

    if (!revoked) {
      next(new NotFoundError());
      return;
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(200).json({
      status: 'revoked',
      credentialId,
    });
  }

  return {
    list,
    rename,
    revoke,
  };
}
