const DEFAULT_WINDOW_MS = 15 * 60 * 1000;
const DEFAULT_BLOCK_MS = 15 * 60 * 1000;
const DEFAULT_MAX_ENTRIES = 10_000;

export function createFailureRateLimiter({
  maxFailures = 5,
  windowMs = DEFAULT_WINDOW_MS,
  blockMs = DEFAULT_BLOCK_MS,
  maxEntries = DEFAULT_MAX_ENTRIES,
} = {}) {
  if (
    !Number.isSafeInteger(maxFailures) ||
    maxFailures < 1 ||
    !Number.isSafeInteger(windowMs) ||
    windowMs < 1 ||
    !Number.isSafeInteger(blockMs) ||
    blockMs < 1 ||
    !Number.isSafeInteger(maxEntries) ||
    maxEntries < 1
  ) {
    throw new Error('Invalid rate limiter configuration');
  }

  const entries = new Map();

  function prune(now) {
    for (const [key, entry] of entries) {
      if (entry.blockedUntil > now) {
        continue;
      }

      if (entry.blockedUntil > 0 || now - entry.firstFailureAt > windowMs) {
        entries.delete(key);
      }
    }
  }

  function evictOldest() {
    let oldestKey = null;
    let oldestTime = Number.POSITIVE_INFINITY;

    for (const [key, entry] of entries) {
      if (entry.firstFailureAt < oldestTime) {
        oldestTime = entry.firstFailureAt;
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
      return { blocked: false, retryAfterSeconds: 0 };
    }

    if (entry.blockedUntil > now) {
      return {
        blocked: true,
        retryAfterSeconds: Math.max(
          1,
          Math.ceil((entry.blockedUntil - now) / 1000),
        ),
      };
    }

    if (entry.blockedUntil > 0 || now - entry.firstFailureAt > windowMs) {
      entries.delete(key);
    }

    return { blocked: false, retryAfterSeconds: 0 };
  }

  function recordFailure(key, now = Date.now()) {
    if (entries.size >= maxEntries) {
      prune(now);
    }

    if (entries.size >= maxEntries) {
      evictOldest();
    }

    const entry = entries.get(key);

    if (
      entry === undefined ||
      entry.blockedUntil > 0 ||
      now - entry.firstFailureAt > windowMs
    ) {
      entries.set(key, {
        count: 1,
        firstFailureAt: now,
        blockedUntil: 0,
      });

      return { blocked: false, retryAfterSeconds: 0 };
    }

    entry.count += 1;

    if (entry.count >= maxFailures) {
      entry.blockedUntil = now + blockMs;

      return {
        blocked: true,
        retryAfterSeconds: Math.ceil(blockMs / 1000),
      };
    }

    return { blocked: false, retryAfterSeconds: 0 };
  }

  function reset(key) {
    entries.delete(key);
  }

  return {
    check,
    recordFailure,
    reset,
  };
}
