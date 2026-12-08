
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';

import {
  createSession,
  createSessionCookie,
} from './session.js';

import {
  createCsrfCookie,
  generateCsrfToken,
} from './csrf.js';

import {
  AuthenticationFailedError,
  DatabaseUnavailableError,
  InvalidAuthenticationChallengeError,
  ValidationError,
} from '../security/errors.js';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

function requireExactProperties(value, expectedProperties) {
  if (
    typeof value !== 'object' ||
    value === null ||
    Array.isArray(value)
  ) {
    throw new ValidationError();
  }

  const actualProperties = Object.keys(value).sort();
  const expected = [...expectedProperties].sort();

  if (
    actualProperties.length !== expected.length ||
    actualProperties.some(
      (property, index) => property !== expected[index],
    )
  ) {
    throw new ValidationError();
  }
}

function decodeCanonicalBase64Url(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    !BASE64URL_PATTERN.test(value)
  ) {
    throw new AuthenticationFailedError();
  }

  const decoded = Buffer.from(value, 'base64url');

  if (
    decoded.length === 0 ||
    decoded.toString('base64url') !== value
  ) {
    throw new AuthenticationFailedError();
  }

  return decoded;
}

function uuidToBytes(uuid) {
  if (typeof uuid !== 'string' || !UUID_PATTERN.test(uuid)) {
    throw new AuthenticationFailedError();
  }

  return Buffer.from(uuid.replaceAll('-', ''), 'hex');
}

function mapTransports(transports) {
  const transportMap = {
    USB: 'usb',
    NFC: 'nfc',
    BLE: 'ble',
    INTERNAL: 'internal',
    HYBRID: 'hybrid',
    CABLE: 'cable',
  };

  return transports
    .map((transport) => transportMap[transport])
    .filter(Boolean);
}

function validateAuthenticationResponse(response) {
  if (
    typeof response !== 'object' ||
    response === null ||
    Array.isArray(response)
  ) {
    throw new AuthenticationFailedError();
  }

  if (
    typeof response.id !== 'string' ||
    typeof response.rawId !== 'string' ||
    response.type !== 'public-key' ||
    typeof response.response !== 'object' ||
    response.response === null ||
    Array.isArray(response.response)
  ) {
    throw new AuthenticationFailedError();
  }

  const idBytes = decodeCanonicalBase64Url(response.id);
  const rawIdBytes = decodeCanonicalBase64Url(response.rawId);

  if (!idBytes.equals(rawIdBytes)) {
    throw new AuthenticationFailedError();
  }

  if (
    typeof response.response.clientDataJSON !== 'string' ||
    typeof response.response.authenticatorData !== 'string' ||
    typeof response.response.signature !== 'string'
  ) {
    throw new AuthenticationFailedError();
  }

  return idBytes;
}

async function recordCounterAnomaly(prisma, logger, { userId }) {
  try {
    await prisma.securityEvent.create({
      data: {
        userId,
        eventType: 'PASSKEY_COUNTER_ANOMALY',
        authMethod: 'PASSKEY',
        outcome: 'DENIED',
        reasonCode: 'COUNTER_REGRESSION',
      },
    });
  } catch {
    try {
      logger.error(
        JSON.stringify({
          event: 'passkey_counter_anomaly_audit_failed',
        }),
      );
    } catch {
      // Do not expose authentication data in logs.
    }
  }
}

async function recordAuthenticationFailure(
  prisma,
  logger,
  { userId = null, reasonCode },
) {
  try {
    await prisma.securityEvent.create({
      data: {
        userId,
        eventType: 'PASSKEY_AUTHENTICATION_FAILED',
        authMethod: 'PASSKEY',
        outcome: 'FAILURE',
        reasonCode,
      },
    });
  } catch {
    try {
      logger.error(
        JSON.stringify({
          event: 'passkey_authentication_audit_failed',
          reasonCode,
        }),
      );
    } catch {
      // Do not expose authentication data in logs.
    }
  }
}

export function createPasskeyAuthenticationHandlers(
  config,
  {
    logger = console,
    prisma,
    webauthn = {},
  } = {},
) {
  if (!prisma) {
    throw new Error('Passkey authentication requires Prisma.');
  }

  const webauthnApi = {
    generateAuthenticationOptions,
    verifyAuthenticationResponse,
    ...webauthn,
  };

  async function loginOptions(request, response) {
    requireExactProperties(request.body, []);

    let options;

    try {
      options = await webauthnApi.generateAuthenticationOptions({
        rpID: config.webauthn.rpId,
        timeout: config.webauthn.challengeTtlMs,
        userVerification: 'required',
      });

      const challenge = decodeCanonicalBase64Url(options.challenge);

      const expiresAt = new Date(
        Date.now() + config.webauthn.challengeTtlMs,
      );

      const ceremony = await prisma.passkeyAuthenticationChallenge.create({
        data: {
          challenge,
          expiresAt,
        },
        select: {
          id: true,
        },
      });

      response.setHeader('Cache-Control', 'no-store');

      response.status(200).json({
        ceremonyId: ceremony.id,
        options,
      });
    } catch (error) {
      if (error instanceof ValidationError) {
        throw error;
      }

      logger.error(
        JSON.stringify({
          event: 'passkey_authentication_options_failed',
          requestId: request.requestId,
        }),
      );

      throw new DatabaseUnavailableError();
    }
  }

  async function loginVerify(request, response) {
    requireExactProperties(request.body, [
      'ceremonyId',
      'response',
    ]);

    const {
      ceremonyId,
      response: authenticationResponse,
    } = request.body;

    if (
      typeof ceremonyId !== 'string' ||
      !UUID_PATTERN.test(ceremonyId)
    ) {
      throw new InvalidAuthenticationChallengeError();
    }

    let challengeRecord;

    try {
      challengeRecord =
        await prisma.passkeyAuthenticationChallenge.findUnique({
          where: {
            id: ceremonyId,
          },
          select: {
            id: true,
            challenge: true,
            expiresAt: true,
            consumedAt: true,
          },
        });
    } catch {
      throw new DatabaseUnavailableError();
    }

    if (
      !challengeRecord ||
      challengeRecord.consumedAt !== null ||
      challengeRecord.expiresAt.getTime() <= Date.now()
    ) {
      throw new InvalidAuthenticationChallengeError();
    }

    let consumed;

    try {
      consumed = await prisma.$queryRaw`
        UPDATE "passkey_authentication_challenges"
        SET "consumed_at" = clock_timestamp()
        WHERE "id" = CAST(${ceremonyId} AS UUID)
          AND "consumed_at" IS NULL
          AND "expires_at" > clock_timestamp()
        RETURNING "id"
      `;
    } catch {
      throw new DatabaseUnavailableError();
    }

    if (consumed.length !== 1) {
      throw new InvalidAuthenticationChallengeError();
    }

    let credentialId;

    try {
      credentialId = validateAuthenticationResponse(
        authenticationResponse,
      );
    } catch {
      await recordAuthenticationFailure(prisma, logger, {
        reasonCode: 'INVALID_RESPONSE',
      });

      throw new AuthenticationFailedError();
    }

    let passkey;

    try {
      passkey = await prisma.passkeyCredential.findUnique({
        where: {
          credentialId,
        },
        include: {
          user: {
            select: {
              id: true,
              email: true,
              displayName: true,
              status: true,
              deletedAt: true,
            },
          },
        },
      });
    } catch {
      throw new DatabaseUnavailableError();
    }

    if (
      !passkey ||
      passkey.revokedAt !== null ||
      passkey.user.status !== 'ACTIVE' ||
      passkey.user.deletedAt !== null
    ) {
      await recordAuthenticationFailure(prisma, logger, {
        userId: passkey?.userId ?? null,
        reasonCode: 'CREDENTIAL_NOT_ELIGIBLE',
      });

      throw new AuthenticationFailedError();
    }

    if (
      authenticationResponse.response.userHandle !== undefined &&
      authenticationResponse.response.userHandle !== null
    ) {
      let userHandle;

      try {
        userHandle = decodeCanonicalBase64Url(
          authenticationResponse.response.userHandle,
        );
      } catch {
        await recordAuthenticationFailure(prisma, logger, {
          userId: passkey.userId,
          reasonCode: 'INVALID_USER_HANDLE',
        });

        throw new AuthenticationFailedError();
      }

      if (!userHandle.equals(uuidToBytes(passkey.userId))) {
        await recordAuthenticationFailure(prisma, logger, {
          userId: passkey.userId,
          reasonCode: 'USER_HANDLE_MISMATCH',
        });

        throw new AuthenticationFailedError();
      }
    }

    // Check that the stored counter can be safely converted to Number.
    if (
      passkey.signCounter < 0n ||
      passkey.signCounter > BigInt(Number.MAX_SAFE_INTEGER)
    ) {
      await recordAuthenticationFailure(prisma, logger, {
        userId: passkey.userId,
        reasonCode: 'INVALID_STORED_COUNTER',
      });

      throw new AuthenticationFailedError();
    }

    let verification;

    try {
      verification = await webauthnApi.verifyAuthenticationResponse({
        response: authenticationResponse,
        expectedChallenge: Buffer.from(
          challengeRecord.challenge,
        ).toString('base64url'),
        expectedOrigin: config.webauthn.origin,
        expectedRPID: config.webauthn.rpId,
        expectedType: 'webauthn.get',
        requireUserVerification: true,
        credential: {
          id: Buffer.from(passkey.credentialId).toString('base64url'),
          publicKey: new Uint8Array(passkey.publicKey),
          counter: Number(passkey.signCounter),
          transports: mapTransports(passkey.transports),
        },
      });
    } catch {
      await recordAuthenticationFailure(prisma, logger, {
        userId: passkey.userId,
        reasonCode: 'SIGNATURE_VERIFICATION_FAILED',
      });

      throw new AuthenticationFailedError();
    }

    if (
      verification.verified !== true ||
      verification.authenticationInfo.userVerified !== true ||
      verification.authenticationInfo.credentialID !==
        Buffer.from(passkey.credentialId).toString('base64url') ||
      !Number.isSafeInteger(
        verification.authenticationInfo.newCounter,
      ) ||
      verification.authenticationInfo.newCounter < 0
    ) {
      await recordAuthenticationFailure(prisma, logger, {
        userId: passkey.userId,
        reasonCode: 'VERIFICATION_REJECTED',
      });

      throw new AuthenticationFailedError();
    }

    const authenticationInfo = verification.authenticationInfo;

    if (
      passkey.signCounter > 0n &&
      authenticationInfo.newCounter > 0 &&
      BigInt(authenticationInfo.newCounter) <= passkey.signCounter
    ) {
      await recordCounterAnomaly(prisma, logger, {
        userId: passkey.userId,
      });

      await recordAuthenticationFailure(prisma, logger, {
        userId: passkey.userId,
        reasonCode: 'COUNTER_REGRESSION',
      });

      throw new AuthenticationFailedError();
    }

    const deviceType =
      authenticationInfo.credentialDeviceType === 'multiDevice'
        ? 'MULTI_DEVICE'
        : 'SINGLE_DEVICE';

    try {
      const updated = await prisma.passkeyCredential.updateMany({
        where: {
          id: passkey.id,
          signCounter: passkey.signCounter,
          revokedAt: null,
          user: {
            status: 'ACTIVE',
            deletedAt: null,
          },
        },
        data: {
          signCounter: BigInt(authenticationInfo.newCounter),
          deviceType,
          backupEligible:
            authenticationInfo.credentialDeviceType === 'multiDevice',
          backupState: authenticationInfo.credentialBackedUp,
          lastUsedAt: new Date(),
        },
      });

      if (updated.count !== 1) {
        await recordAuthenticationFailure(prisma, logger, {
          userId: passkey.userId,
          reasonCode: 'CREDENTIAL_UPDATE_CONFLICT',
        });

        throw new AuthenticationFailedError();
      }
    } catch (error) {
      if (error instanceof AuthenticationFailedError) {
        throw error;
      }

      throw new DatabaseUnavailableError();
    }

    let created;

    try {
      created = await createSession(prisma, {
        userId: passkey.userId,
        authMethod: 'PASSKEY',
      });
    } catch (error) {
      if (error?.message === 'USER_NOT_ELIGIBLE') {
        await recordAuthenticationFailure(prisma, logger, {
          userId: passkey.userId,
          reasonCode: 'USER_NOT_ELIGIBLE',
        });

        throw new AuthenticationFailedError();
      }

      throw new DatabaseUnavailableError();
    }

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

    response.setHeader('Cache-Control', 'no-store');

    response.status(200).json({
      status: 'authenticated',
      user: {
        id: passkey.user.id,
        email: passkey.user.email,
        displayName: passkey.user.displayName,
      },
      authMethod: 'PASSKEY',
    });
  }

  return {
    loginOptions,
    loginVerify,
  };
}
