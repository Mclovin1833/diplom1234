
import { validateSession } from '../auth/session.js';
import { parseCookieHeader } from './cookies.js';
import { UnauthorizedError } from './errors.js';

export function requireSession(prisma, config) {
  return async (request, _response, next) => {
    try {
      const cookies = parseCookieHeader(request.headers.cookie);
      const token = cookies[config.cookie.name];

      if (!token) {
        next(new UnauthorizedError());
        return;
      }

      const session = await validateSession(prisma, token);

      if (!session) {
        next(new UnauthorizedError());
        return;
      }

      request.session = session;
      request.user = session.user;

      next();
    } catch (error) {
      next(error);
    }
  };
}
