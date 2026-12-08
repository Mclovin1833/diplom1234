import { createHash } from 'node:crypto';

import { RateLimitedError } from './errors.js';

// Process-local state: limits are not shared across Node processes, restarts,
// or multiple instances. A shared store is required for horizontal scaling.
const DEFAULT_MAX_ENTRIES = 10_000;

function hashPart(value) {
  return createHash('sha256')
    .update(value, 'utf8')
    .digest('base64url')
    .slice(0, 22);
}

export function clientAddress(request) {
  return request.ip ?? request.socket?.remoteAddress ?? 'unknown';
}

export function createRequestRateLimiter({
  max,
  windowMs,
  maxEntries = DEFAULT_MAX_ENTRIES,
} = {}) {
  if (
    !Number.isSafeInteger(max) ||
    max < 1 ||
    !Number.isSafeInteger(windowMs) ||
    windowMs < 1 ||
    !Number.isSafeInteger(maxEntries) ||
    maxEntries < 1
  ) {
    throw new Error('Invalid request rate limiter configuration');
  }

  const entries = new Map();

  function prune(now) {
    for (const [key, entry] of entries) {
      if (now - entry.windowStart >= windowMs) {
        entries.delete(key);
      }
    }
  }

  function evictOldest() {
    let oldestKey = null;
    let oldestTime = Number.POSITIVE_INFINITY;

    for (const [key, entry] of entries) {
      if (entry.windowStart < oldestTime) {
        oldestTime = entry.windowStart;
        oldestKey = key;
      }
    }

    if (oldestKey !== null) {
      entries.delete(oldestKey);
    }
  }

  function check(key, now = Date.now()) {
    const entry = entries.get(key);

    if (entry === undefined) {
      return { limited: false, retryAfterSeconds: 0 };
    }

    if (now - entry.windowStart >= windowMs) {
      entries.delete(key);
      return { limited: false, retryAfterSeconds: 0 };
    }

    if (entry.count >= max) {
      return {
        limited: true,
        retryAfterSeconds: Math.max(
          1,
          Math.ceil((entry.windowStart + windowMs - now) / 1000),
        ),
      };
    }

    return { limited: false, retryAfterSeconds: 0 };
  }

  function record(key, now = Date.now()) {
    if (entries.size >= maxEntries) {
      prune(now);
    }

    if (entries.size >= maxEntries) {
      evictOldest();
    }

    const entry = entries.get(key);

    if (entry === undefined || now - entry.windowStart >= windowMs) {
      entries.set(key, { count: 1, windowStart: now });
      return;
    }

    entry.count += 1;
  }

  function reset(key) {
    entries.delete(key);
  }

  return {
    check,
    record,
    reset,
  };
}

export function createRateLimitMiddleware(
  limiter,
  { keysForRequest },
) {
  if (typeof keysForRequest !== 'function') {
    throw new Error('Rate limit middleware requires a key function');
  }

  return (request, response, next) => {
    const keys = keysForRequest(request)
      .map((parts) => parts.filter(
        (part) => typeof part === 'string' && part.length > 0,
      ))
      .filter((parts) => parts.length > 0)
      .map((parts) => parts.map(hashPart).join(':'));

    if (keys.length === 0) {
      next();
      return;
    }

    let retryAfterSeconds = 0;

    for (const key of keys) {
      const result = limiter.check(key);

      if (result.limited) {
        retryAfterSeconds = Math.max(
          retryAfterSeconds,
          result.retryAfterSeconds,
        );
      }
    }

    if (retryAfterSeconds > 0) {
      response.setHeader('Retry-After', String(retryAfterSeconds));
      next(new RateLimitedError());
      return;
    }

    for (const key of keys) {
      limiter.record(key);
    }

    next();
  };
}
