import { randomUUID } from 'node:crypto';
import { ContentTypeError } from './errors.js';

const REQUEST_ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/;

export function requestId(request, response, next) {
  const suppliedId = request.get('X-Request-Id');
  const requestIdValue = suppliedId && REQUEST_ID_PATTERN.test(suppliedId)
    ? suppliedId
    : randomUUID();

  request.requestId = requestIdValue;
  response.setHeader('X-Request-Id', requestIdValue);
  next();
}

export function securityHeaders(config) {
  return (_request, response, next) => {
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('X-Frame-Options', 'DENY');
    response.setHeader('Referrer-Policy', 'no-referrer');
    response.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    response.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    response.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    response.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
    response.setHeader('Cache-Control', 'no-store');

    if (config.headers.enableHsts) {
      response.setHeader('Strict-Transport-Security', 'max-age=31536000');
    }

    next();
  };
}

export function createSafeRequestLogger(logger = console) {
  return (request, response, next) => {
    const startedAt = process.hrtime.bigint();

    response.once('finish', () => {
      const route = request.route?.path
        ? String(request.route.path)
        : 'unmatched';
      const durationMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;

      try {
        logger.log(JSON.stringify({
          event: 'request_complete',
          requestId: request.requestId,
          method: request.method,
          route,
          status: response.statusCode,
          durationMs: Number(durationMs.toFixed(3)),
        }));
      } catch {
        return;
      }
    });

    next();
  };
}

export function requireJsonContentType(request, _response, next) {
  const contentLength = request.headers['content-length'];
  const transferEncoding = request.headers['transfer-encoding'];
  const hasBody = (contentLength !== undefined && contentLength !== '0') || transferEncoding !== undefined;

  if (!hasBody) {
    next();
    return;
  }

  const contentType = String(request.headers['content-type'] || '')
    .split(';', 1)[0]
    .trim()
    .toLowerCase();

  if (contentType !== 'application/json') {
    next(new ContentTypeError());
    return;
  }

  next();
}
