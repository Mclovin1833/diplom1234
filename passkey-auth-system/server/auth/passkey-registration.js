import { createHash, randomBytes } from 'node:crypto';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import {
  CredentialAlreadyRegisteredError,
  DatabaseUnavailableError,
  InvalidEnrollmentGrantError,
  InvalidRegistrationChallengeError,
  InvalidRegistrationResponseError,
  ValidationError,
} from '../security/errors.js';
import { assertPlainObject, normalizeEmail, requireString } from '../security/validation.js';
import { recordSecurityEvent } from './audit.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ENROLLMENT_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const AAGUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TRANSPORT_MAP = Object.freeze({
  usb: 'USB',
  nfc: 'NFC',
  ble: 'BLE',
  internal: 'INTERNAL',
  hybrid: 'HYBRID',
  cable: 'CABLE',
  'smart-card': 'SMART_CARD',
});
const WEBAUTHN_TRANSPORT_MAP = Object.freeze({
  USB: 'usb',
  NFC: 'nfc',
  BLE: 'ble',
  INTERNAL: 'internal',
  HYBRID: 'hybrid',
  CABLE: 'cable',
  SMART_CARD: 'smart-card',
});

function requireExactProperties(body, properties) {
  const object = assertPlainObject(body);

  if (
    Object.keys(object).length !== properties.length ||
    properties.some((property) => !Object.hasOwn(object, property))
  ) {
    throw new ValidationError();
  }

  return object;
}

function requireEnrollmentToken(value) {
  const token = requireString(value, { maxLength: 43 });

  if (!ENROLLMENT_TOKEN_PATTERN.test(token)) {
    throw new ValidationError();
  }

  const decoded = Buffer.from(token, 'base64url');

  if (decoded.length !== 32 || decoded.toString('base64url') !== token) {
    throw new ValidationError();
  }

  return token;
}

function requireCeremonyId(value) {
  const ceremonyId = requireString(value, { maxLength: 36 }).toLowerCase();

  if (!UUID_PATTERN.test(ceremonyId)) {
    throw new ValidationError();
  }

  return ceremonyId;
}

function hashEnrollmentToken(token) {
  return createHash('sha256').update(token, 'utf8').digest();
}

function isEligibleUser(user) {
  return user !== null && user.status === 'ACTIVE' && user.deletedAt === null;
}

function uuidToBytes(uuid) {
  if (typeof uuid !== 'string' || !UUID_PATTERN.test(uuid)) {
    throw new InvalidRegistrationResponseError();
  }

  return Buffer.from(uuid.replaceAll('-', ''), 'hex');
}

function decodeCanonicalBase64Url(value) {
  if (typeof value !== 'string' || !BASE64URL_PATTERN.test(value)) {
    throw new InvalidRegistrationResponseError();
  }

  const decoded = Buffer.from(value, 'base64url');

  if (decoded.length === 0 || decoded.toString('base64url') !== value) {
    throw new InvalidRegistrationResponseError();
  }

  return decoded;
}

function aaguidToBytes(value) {
  if (typeof value !== 'string' || !AAGUID_PATTERN.test(value)) {
    throw new InvalidRegistrationResponseError();
  }

  return Buffer.from(value.replaceAll('-', ''), 'hex');
}

function mapTransports(value) {
  if (value === undefined) {
    return [];
  }

  if (!Array.isArray(value)) {
    throw new InvalidRegistrationResponseError();
  }

  const transports = new Set();

  for (const transport of value) {
    if (typeof transport !== 'string' || !Object.hasOwn(TRANSPORT_MAP, transport)) {
      throw new InvalidRegistrationResponseError();
    }

    transports.add(TRANSPORT_MAP[transport]);
  }

  return [...transports];
}

function mapAuthenticatorAttachment(value) {
  if (value === undefined || value === null) {
    return null;
  }

  if (value === 'platform') {
    return 'PLATFORM';
  }

  if (value === 'cross-platform') {
    return 'CROSS_PLATFORM';
  }

  throw new InvalidRegistrationResponseError();
}

function mapVerifiedRegistration(verification, response) {
  const registrationInfo = verification.registrationInfo;
  const credential = registrationInfo.credential;
  const credentialId = decodeCanonicalBase64Url(credential.id);
  const rawId = decodeCanonicalBase64Url(response.rawId);

  if (!credentialId.equals(rawId)) {
    throw new InvalidRegistrationResponseError();
  }

  if (
    !(credential.publicKey instanceof Uint8Array) ||
    credential.publicKey.length === 0 ||
    !Number.isSafeInteger(credential.counter) ||
    credential.counter < 0 ||
    registrationInfo.userVerified !== true ||
    registrationInfo.credentialDeviceType !== 'singleDevice' &&
      registrationInfo.credentialDeviceType !== 'multiDevice' ||
    typeof registrationInfo.credentialBackedUp !== 'boolean'
  ) {
    throw new InvalidRegistrationResponseError();
  }

  return {
    credentialId,
    publicKey: Buffer.from(credential.publicKey),
    signCounter: BigInt(credential.counter),
    backupEligible: registrationInfo.credentialDeviceType === 'multiDevice',
    backupState: registrationInfo.credentialBackedUp,
    deviceType: registrationInfo.credentialDeviceType === 'multiDevice' ? 'MULTI_DEVICE' : 'SINGLE_DEVICE',
    authenticatorAttachment: mapAuthenticatorAttachment(response.authenticatorAttachment),
    transports: mapTransports(credential.transports),
    aaguid: aaguidToBytes(registrationInfo.aaguid),
  };
}

function isCredentialUniqueViolation(error) {
  if (error?.code !== 'P2002') {
    return false;
  }

  const target = error.meta?.target;

  if (typeof target === 'string') {
    return target === 'credentialId' ||
      target === 'credential_id' ||
      target === 'passkey_credentials_credential_id_key';
  }

  return Array.isArray(target) &&
    target.length === 1 &&
    (target[0] === 'credentialId' ||
      target[0] === 'credential_id' ||
      target[0] === 'passkey_credentials_credential_id_key');
}

function safeLog(logger, entry) {
  try {
    logger.error(JSON.stringify(entry));
  } catch {
    return;
  }
}

export function createPasskeyRegistrationHandlers(config, {
  prisma,
  mailer,
  logger = console,
  webauthn = { generateRegistrationOptions, verifyRegistrationResponse },
} = {}) {
  return Object.freeze({
    async enrollmentLinks(request, response, next) {
      let email;

      try {
        const body = requireExactProperties(request.body, ['email']);
        email = normalizeEmail(body.email);
      } catch (error) {
        next(error);
        return;
      }

      try {
        const user = await prisma.user.findUnique({
          where: { email },
          select: { id: true, email: true, status: true, deletedAt: true },
        });

        if (!isEligibleUser(user)) {
          safeLog(logger, {
            event: 'enrollment_user_ineligible',
            requestId: request.requestId,
          });

          response.status(202).json({
            message: 'If an eligible account exists, an enrollment link has been sent.',
          });
          return;
        }

        const token = randomBytes(32).toString('base64url');
        const expiresAt = new Date(Date.now() + config.webauthn.enrollmentGrantTtlMs);

        await prisma.passkeyEnrollmentGrant.create({
          data: {
            userId: user.id,
            tokenHash: hashEnrollmentToken(token),
            expiresAt,
          },
        });

        const enrollmentUrl = `${config.webauthn.origin}/register-passkey#token=${token}`;

        try {
          await mailer.sendEnrollmentLink({ email, enrollmentUrl });
        } catch {
          safeLog(logger, {
            event: 'enrollment_email_failed',
            requestId: request.requestId,
          });
        }
      } catch {
        safeLog(logger, {
          event: 'enrollment_grant_failed',
          requestId: request.requestId,
        });
      }

      response.status(202).json({
        message: 'If an eligible account exists, an enrollment link has been sent.',
      });
    },

    async registrationOptions(request, response, next) {
      let enrollmentToken;

      try {
        const body = requireExactProperties(request.body, ['enrollmentToken']);
        enrollmentToken = requireEnrollmentToken(body.enrollmentToken);
      } catch (error) {
        next(error);
        return;
      }

      let grant;

      try {
        grant = await prisma.passkeyEnrollmentGrant.findUnique({
          where: { tokenHash: hashEnrollmentToken(enrollmentToken) },
          include: {
            user: {
              include: {
                passkeys: {
                  where: { revokedAt: null },
                  select: { credentialId: true, transports: true },
                },
              },
            },
          },
        });
      } catch {
        next(new DatabaseUnavailableError());
        return;
      }

      const now = new Date();

      if (
        grant === null ||
        grant.consumedAt !== null ||
        grant.expiresAt.getTime() <= now.getTime() ||
        !isEligibleUser(grant.user)
      ) {
        if (grant !== null) {
          await recordSecurityEvent(prisma, logger, {
            requestId: request.requestId,
            userId: grant.userId,
            eventType: 'PASSKEY_REGISTRATION_FAILED',
            authMethod: 'PASSKEY',
            outcome: 'DENIED',
            reasonCode: 'INVALID_ENROLLMENT_GRANT',
          });
        }

        next(new InvalidEnrollmentGrantError());
        return;
      }

      let challenge;
      let options;

      try {
        challenge = randomBytes(32);

        options = await webauthn.generateRegistrationOptions({
          rpName: config.webauthn.rpName,
          rpID: config.webauthn.rpId,
          userName: grant.user.email,
          userDisplayName: grant.user.displayName || grant.user.email,
          userID: uuidToBytes(grant.user.id),
          challenge,
          timeout: config.webauthn.challengeTtlMs,
          attestationType: 'none',
          excludeCredentials: grant.user.passkeys.map((passkey) => ({
            id: Buffer.from(passkey.credentialId).toString('base64url'),
            transports: passkey.transports.map((transport) => WEBAUTHN_TRANSPORT_MAP[transport]),
          })),
          authenticatorSelection: {
            residentKey: 'required',
            userVerification: 'required',
          },
        });
      } catch (error) {
        next(error);
        return;
      }

      try {
        const ceremony = await prisma.$transaction(async (transaction) => {
          const claimed = await transaction.$queryRaw`
            UPDATE "passkey_enrollment_grants"
            SET "consumed_at" = LEAST(clock_timestamp(), "expires_at")
            WHERE "id" = CAST(${grant.id} AS UUID)
              AND "consumed_at" IS NULL
              AND "expires_at" > clock_timestamp()
              AND EXISTS (
                SELECT 1
                FROM "users"
                WHERE "users"."id" = "passkey_enrollment_grants"."user_id"
                  AND "users"."status" = 'ACTIVE'
                  AND "users"."deleted_at" IS NULL
              )
            RETURNING "id"
          `;

          if (claimed.length !== 1) {
            throw new InvalidEnrollmentGrantError();
          }

          const createdChallenge = await transaction.passkeyRegistrationChallenge.create({
            data: {
              userId: grant.userId,
              challenge,
              expiresAt: new Date(now.getTime() + config.webauthn.challengeTtlMs),
            },
            select: { id: true },
          });

          await transaction.securityEvent.create({
            data: {
              userId: grant.userId,
              eventType: 'PASSKEY_REGISTRATION_STARTED',
              authMethod: 'PASSKEY',
              outcome: 'SUCCESS',
            },
          });

          return createdChallenge;
        });

        response.status(200).json({ ceremonyId: ceremony.id, options });
      } catch (error) {
        next(error instanceof InvalidEnrollmentGrantError
          ? error
          : new DatabaseUnavailableError());
      }
    },

    async registrationVerify(request, response, next) {
      let ceremonyId;
      let registrationResponse;

      try {
        const body = requireExactProperties(request.body, ['ceremonyId', 'response']);
        ceremonyId = requireCeremonyId(body.ceremonyId);
        registrationResponse = assertPlainObject(body.response);
      } catch (error) {
        next(error);
        return;
      }

      let challenge;

      try {
        challenge = await prisma.passkeyRegistrationChallenge.findUnique({
          where: { id: ceremonyId },
          include: {
            user: { select: { id: true, status: true, deletedAt: true } },
          },
        });
      } catch {
        next(new DatabaseUnavailableError());
        return;
      }

      const now = new Date();

      if (
        challenge === null ||
        challenge.consumedAt !== null ||
        challenge.expiresAt.getTime() <= now.getTime() ||
        !isEligibleUser(challenge.user)
      ) {
        if (challenge !== null) {
          await recordSecurityEvent(prisma, logger, {
            requestId: request.requestId,
            userId: challenge.userId,
            eventType: 'PASSKEY_REGISTRATION_FAILED',
            authMethod: 'PASSKEY',
            outcome: 'DENIED',
            reasonCode: 'INVALID_REGISTRATION_CHALLENGE',
          });
        }

        next(new InvalidRegistrationChallengeError());
        return;
      }

      try {
        await prisma.$transaction(async (transaction) => {
          const result = await transaction.$queryRaw`
            UPDATE "passkey_registration_challenges"
            SET "consumed_at" = LEAST(clock_timestamp(), "expires_at")
            WHERE "id" = CAST(${challenge.id} AS UUID)
              AND "consumed_at" IS NULL
              AND "expires_at" > clock_timestamp()
              AND EXISTS (
                SELECT 1
                FROM "users"
                WHERE "users"."id" = "passkey_registration_challenges"."user_id"
                  AND "users"."status" = 'ACTIVE'
                  AND "users"."deleted_at" IS NULL
              )
            RETURNING "id"
          `;

          if (result.length !== 1) {
            throw new InvalidRegistrationChallengeError();
          }
        });
      } catch (error) {
        next(error instanceof InvalidRegistrationChallengeError
          ? error
          : new DatabaseUnavailableError());
        return;
      }

      let verification;

      try {
        verification = await webauthn.verifyRegistrationResponse({
          response: registrationResponse,
          expectedChallenge: Buffer.from(challenge.challenge).toString('base64url'),
          expectedOrigin: config.webauthn.origin,
          expectedRPID: config.webauthn.rpId,
          expectedType: 'webauthn.create',
          requireUserPresence: true,
          requireUserVerification: true,
        });
      } catch {
        safeLog(logger, {
          event: 'passkey_verification_failed',
          requestId: request.requestId,
        });

        await recordSecurityEvent(prisma, logger, {
          requestId: request.requestId,
          userId: challenge.userId,
          eventType: 'PASSKEY_REGISTRATION_FAILED',
          authMethod: 'PASSKEY',
          outcome: 'FAILURE',
          reasonCode: 'VERIFICATION_FAILED',
        });

        next(new InvalidRegistrationResponseError());
        return;
      }

      if (!verification.verified || verification.registrationInfo === undefined) {
        await recordSecurityEvent(prisma, logger, {
          requestId: request.requestId,
          userId: challenge.userId,
          eventType: 'PASSKEY_REGISTRATION_FAILED',
          authMethod: 'PASSKEY',
          outcome: 'FAILURE',
          reasonCode: 'VERIFICATION_REJECTED',
        });

        next(new InvalidRegistrationResponseError());
        return;
      }

      if (
        verification.registrationInfo.origin !== config.webauthn.origin ||
        verification.registrationInfo.rpID !== config.webauthn.rpId
      ) {
        await recordSecurityEvent(prisma, logger, {
          requestId: request.requestId,
          userId: challenge.userId,
          eventType: 'PASSKEY_REGISTRATION_FAILED',
          authMethod: 'PASSKEY',
          outcome: 'DENIED',
          reasonCode: 'ORIGIN_MISMATCH',
        });

        next(new InvalidRegistrationResponseError());
        return;
      }

      let credentialData;

      try {
        credentialData = mapVerifiedRegistration(verification, registrationResponse);
      } catch (error) {
        await recordSecurityEvent(prisma, logger, {
          requestId: request.requestId,
          userId: challenge.userId,
          eventType: 'PASSKEY_REGISTRATION_FAILED',
          authMethod: 'PASSKEY',
          outcome: 'FAILURE',
          reasonCode: 'INVALID_RESPONSE',
        });

        next(error instanceof InvalidRegistrationResponseError
          ? error
          : new InvalidRegistrationResponseError());
        return;
      }

      try {
        await prisma.$transaction(async (transaction) => {
          const eligibleUsers = await transaction.$queryRaw`
            SELECT "id"
            FROM "users"
            WHERE "id" = CAST(${challenge.userId} AS UUID)
              AND "status" = 'ACTIVE'
              AND "deleted_at" IS NULL
            FOR UPDATE
          `;

          if (eligibleUsers.length !== 1) {
            throw new InvalidRegistrationChallengeError();
          }

          await transaction.passkeyCredential.create({
            data: {
              ...credentialData,
              userId: challenge.userId,
            },
          });

          await transaction.securityEvent.create({
            data: {
              userId: challenge.userId,
              eventType: 'PASSKEY_REGISTERED',
              authMethod: 'PASSKEY',
              outcome: 'SUCCESS',
            },
          });
        });
      } catch (error) {
        if (error instanceof InvalidRegistrationChallengeError) {
          next(error);
          return;
        }

        if (isCredentialUniqueViolation(error)) {
          next(new CredentialAlreadyRegisteredError());
          return;
        }

        safeLog(logger, {
          event: 'passkey_credential_persistence_failed',
          requestId: request.requestId,
        });

        next(new DatabaseUnavailableError());
        return;
      }

      response.status(201).json({ status: 'registered' });
    },
  });
}
