import {
  DatabaseUnavailableError,
  ValidationError,
} from '../security/errors.js';
import { assertPlainObject, normalizeEmail } from '../security/validation.js';

const GENERIC_REGISTRATION_MESSAGE =
  'Registration request accepted. If this email can be used, the account is ready to sign in.';

const userSelect = {
  id: true,
  email: true,
  status: true,
  createdAt: true,
};

export function isEmailUniqueViolation(error) {
  if (error?.code !== 'P2002') {
    return false;
  }

  const target = error.meta?.target;

  if (typeof target === 'string') {
    return target === 'email' || target === 'users_email_key';
  }

  return Array.isArray(target) &&
    target.length === 1 &&
    (target[0] === 'email' || target[0] === 'users_email_key');
}

export function createRegistrationHandler(prisma) {
  return async (request, response, next) => {
    let email;

    try {
      const body = assertPlainObject(request.body);

      if (Object.keys(body).length !== 1 || !Object.hasOwn(body, 'email')) {
        throw new ValidationError();
      }

      email = normalizeEmail(body.email);
    } catch (error) {
      next(error);
      return;
    }

    try {
      await prisma.$transaction(async (transaction) => {
        const created = await transaction.user.create({
          data: { email },
          select: userSelect,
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
      // Existing and newly created accounts share one generic response so the
      // endpoint cannot be used to confirm whether an email is registered.
      if (!isEmailUniqueViolation(error)) {
        next(new DatabaseUnavailableError());
        return;
      }
    }

    response.setHeader('Cache-Control', 'no-store');
    response.status(202).json({
      status: 'accepted',
      message: GENERIC_REGISTRATION_MESSAGE,
    });
  };
}
