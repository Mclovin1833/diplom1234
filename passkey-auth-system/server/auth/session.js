
import { createHash, randomBytes } from 'node:crypto';

const SESSION_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function hashSessionToken(token) {
  return createHash('sha256')
    .update(token, 'utf8')
    .digest();
}

export function generateSessionToken() {
  return randomBytes(32).toString('base64url');
}

export function validateSessionToken(token) {
  if (
    typeof token !== 'string' ||
    !SESSION_TOKEN_PATTERN.test(token)
  ) {
    return false;
  }

  const decoded = Buffer.from(token, 'base64url');

  return (
    decoded.length === 32 &&
    decoded.toString('base64url') === token
  );
}

export async function createSession(
  prisma,
  { userId, authMethod = 'PASSKEY' },
) {
  const token = generateSessionToken();
  const tokenHash = hashSessionToken(token);

  const session = await prisma.$transaction(async (transaction) => {
    const users = await transaction.$queryRaw`
      SELECT "id"
      FROM "users"
      WHERE "id" = CAST(${userId} AS UUID)
        AND "status" = 'ACTIVE'
        AND "deleted_at" IS NULL
      FOR UPDATE
    `;

    if (users.length !== 1) {
      throw new Error('USER_NOT_ELIGIBLE');
    }

    const createdSession = await transaction.session.create({
      data: {
        userId,
        tokenHash,
        authMethod,
      },
      select: {
        id: true,
        userId: true,
        authMethod: true,
        createdAt: true,
        expiresAt: true,
        idleExpiresAt: true,
      },
    });

    await transaction.securityEvent.create({
      data: {
        userId,
        sessionId: createdSession.id,
        eventType: 'LOGIN_SUCCEEDED',
        authMethod,
        outcome: 'SUCCESS',
      },
    });

    return createdSession;
  });

  return { token, session };
}

export async function revokeOtherSessions(
  transaction,
  {
    userId,
    currentSessionId,
    reasonCode,
    revocationReason = 'CREDENTIAL_CHANGED',
  },
) {
  const now = new Date();

  const otherSessions = await transaction.session.findMany({
    where: {
      userId,
      id: { not: currentSessionId },
      revokedAt: null,
      expiresAt: { gt: now },
      idleExpiresAt: { gt: now },
    },
    select: {
      id: true,
      authMethod: true,
    },
  });

  let revokedSessions = 0;

  for (const otherSession of otherSessions) {
    const revoked = await transaction.session.updateMany({
      where: {
        id: otherSession.id,
        userId,
        revokedAt: null,
      },
      data: {
        revokedAt: now,
        revocationReason,
      },
    });

    if (revoked.count !== 1) {
      continue;
    }

    revokedSessions += 1;

    await transaction.securityEvent.create({
      data: {
        userId,
        sessionId: otherSession.id,
        eventType: 'SESSION_REVOKED',
        authMethod: otherSession.authMethod,
        outcome: 'SUCCESS',
        reasonCode,
      },
    });
  }

  return revokedSessions;
}

export async function validateSession(prisma, token) {
  if (!validateSessionToken(token)) {
    return null;
  }

  const tokenHash = hashSessionToken(token);

  const existingSession = await prisma.session.findFirst({
    where: {
      tokenHash,
      revokedAt: null,
      expiresAt: { gt: new Date() },
      idleExpiresAt: { gt: new Date() },
      user: {
        status: 'ACTIVE',
        deletedAt: null,
      },
    },
    select: {
      id: true,
    },
  });

  if (!existingSession) {
    return null;
  }

  const updated = await prisma.$queryRaw`
    UPDATE "sessions"
    SET
      "last_seen_at" = clock_timestamp(),
      "idle_expires_at" = LEAST(
        clock_timestamp() + INTERVAL '30 minutes',
        "expires_at"
      )
    WHERE "id" = CAST(${existingSession.id} AS UUID)
      AND "revoked_at" IS NULL
      AND "expires_at" > clock_timestamp()
      AND "idle_expires_at" > clock_timestamp()
      AND EXISTS (
        SELECT 1
        FROM "users"
        WHERE "users"."id" = "sessions"."user_id"
          AND "users"."status" = 'ACTIVE'
          AND "users"."deleted_at" IS NULL
      )
    RETURNING "id"
  `;

  if (updated.length !== 1) {
    return null;
  }

  return prisma.session.findUnique({
    where: {
      id: existingSession.id,
    },
    select: {
      id: true,
      userId: true,
      authMethod: true,
      createdAt: true,
      lastSeenAt: true,
      idleExpiresAt: true,
      expiresAt: true,
      user: {
        select: {
          id: true,
          email: true,
          displayName: true,
          status: true,
        },
      },
    },
  });
}

export function createSessionCookie(config, token, expiresAt) {
  const remainingMs = expiresAt.getTime() - Date.now();

  if (remainingMs <= 0) {
    throw new Error('SESSION_EXPIRED');
  }

  const maxAgeSeconds = Math.floor(
    Math.min(remainingMs, config.cookie.maxAgeMs) / 1000,
  );

  const attributes = [
    `${config.cookie.name}=${token}`,
    'Path=/',
    'HttpOnly',
    `SameSite=${config.cookie.sameSite}`,
    `Max-Age=${maxAgeSeconds}`,
  ];

  if (config.cookie.secure) {
    attributes.push('Secure');
  }

  return attributes.join('; ');
}

export function clearSessionCookie(config) {
  const attributes = [
    `${config.cookie.name}=`,
    'Path=/',
    'HttpOnly',
    `SameSite=${config.cookie.sameSite}`,
    'Max-Age=0',
  ];

  if (config.cookie.secure) {
    attributes.push('Secure');
  }

  return attributes.join('; ');
}
