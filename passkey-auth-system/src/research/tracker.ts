import {
  ApiError,
} from '../api/client';
import {
  isResearchErrorCategory,
  isResearchMethod,
  isResearchOutcome,
  recordResearchAttempt,
  type NewResearchAttempt,
  type ResearchErrorCategory,
  type ResearchMethod,
  type ResearchOutcome,
} from '../api/research';

const ACTIVE_EXPERIMENT_KEY = 'passkey.research.active-experiment.v1';
const PENDING_ATTEMPTS_KEY = 'passkey.research.pending-attempts.v1';
const MAX_DURATION_MS = 30 * 60 * 1000;
const MAX_PENDING_ATTEMPTS = 200;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type ActiveResearchExperiment = {
  experimentId: string;
  name: string;
  authMethod: ResearchMethod;
  startedAt: string;
};

export type PendingResearchAttempt = NewResearchAttempt & {
  experimentId: string;
};

export type ResearchAttemptTimer = {
  experimentId: string;
  authMethod: ResearchMethod;
  startedAt: string;
  startedAtMark: number;
};

export type FlushResearchResult = {
  submitted: number;
  dropped: number;
  pending: number;
};

let flushInFlight: Promise<FlushResearchResult> | null = null;

function getStorage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function isUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID_PATTERN.test(value);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value));
}

function isDuration(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= MAX_DURATION_MS
  );
}

function readJson(key: string): unknown {
  const storage = getStorage();

  if (storage === null) {
    return null;
  }

  try {
    const raw = storage.getItem(key);

    return raw === null ? null : JSON.parse(raw);
  } catch {
    return null;
  }
}

function writeJson(key: string, value: unknown) {
  const storage = getStorage();

  if (storage === null) {
    return;
  }

  try {
    storage.setItem(key, JSON.stringify(value));
  } catch {
    // Recording research metadata is best effort when storage is unavailable.
  }
}

function removeStored(key: string) {
  try {
    getStorage()?.removeItem(key);
  } catch {
    // Ignore storage access failures.
  }
}

function parseActiveExperiment(value: unknown): ActiveResearchExperiment | null {
  if (
    typeof value !== 'object' ||
    value === null ||
    Array.isArray(value)
  ) {
    return null;
  }

  const record = value as Record<string, unknown>;

  if (
    !isUuid(record.experimentId) ||
    typeof record.name !== 'string' ||
    !isResearchMethod(record.authMethod) ||
    !isTimestamp(record.startedAt)
  ) {
    return null;
  }

  return {
    experimentId: record.experimentId,
    name: record.name,
    authMethod: record.authMethod,
    startedAt: record.startedAt,
  };
}

function parsePendingAttempt(value: unknown): PendingResearchAttempt | null {
  if (
    typeof value !== 'object' ||
    value === null ||
    Array.isArray(value)
  ) {
    return null;
  }

  const record = value as Record<string, unknown>;

  if (
    !isUuid(record.experimentId) ||
    !isUuid(record.clientAttemptId) ||
    !isResearchMethod(record.authMethod) ||
    !isTimestamp(record.startedAt) ||
    !isTimestamp(record.completedAt) ||
    !isDuration(record.durationMs) ||
    !isResearchOutcome(record.outcome)
  ) {
    return null;
  }

  const errorCategory =
    record.errorCategory === null
      ? null
      : isResearchErrorCategory(record.errorCategory)
        ? record.errorCategory
        : undefined;

  if (errorCategory === undefined) {
    return null;
  }

  return {
    experimentId: record.experimentId,
    clientAttemptId: record.clientAttemptId,
    authMethod: record.authMethod,
    startedAt: record.startedAt,
    completedAt: record.completedAt,
    durationMs: record.durationMs,
    outcome: record.outcome,
    errorCategory,
  };
}

export function readActiveExperiment(): ActiveResearchExperiment | null {
  const value = readJson(ACTIVE_EXPERIMENT_KEY);
  const parsed = parseActiveExperiment(value);

  if (value !== null && parsed === null) {
    removeStored(ACTIVE_EXPERIMENT_KEY);
  }

  return parsed;
}

export function startActiveExperiment(
  experiment: Omit<ActiveResearchExperiment, 'startedAt'>,
) {
  writeJson(ACTIVE_EXPERIMENT_KEY, {
    ...experiment,
    startedAt: new Date().toISOString(),
  });
}

export function clearActiveExperiment() {
  removeStored(ACTIVE_EXPERIMENT_KEY);
}

export function readPendingAttempts(): PendingResearchAttempt[] {
  const value = readJson(PENDING_ATTEMPTS_KEY);

  if (!Array.isArray(value)) {
    return [];
  }

  return value
    .map(parsePendingAttempt)
    .filter((entry): entry is PendingResearchAttempt => entry !== null);
}

function writePendingAttempts(attempts: PendingResearchAttempt[]) {
  writeJson(PENDING_ATTEMPTS_KEY, attempts);
}

export function pendingAttemptCount(): number {
  return readPendingAttempts().length;
}

function encodeUuid(randomBytes: Uint8Array): string {
  randomBytes[6] = (randomBytes[6] & 0x0f) | 0x40;
  randomBytes[8] = (randomBytes[8] & 0x3f) | 0x80;

  const hex = Array.from(randomBytes, (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');

  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join('-');
}

export function createClientAttemptId(): string {
  if (
    typeof crypto !== 'undefined' &&
    typeof crypto.randomUUID === 'function'
  ) {
    return crypto.randomUUID();
  }

  return encodeUuid(crypto.getRandomValues(new Uint8Array(16)));
}

function startTimerFor(
  allowedMethods: ResearchMethod[],
): ResearchAttemptTimer | null {
  const active = readActiveExperiment();

  if (active === null || !allowedMethods.includes(active.authMethod)) {
    return null;
  }

  return {
    experimentId: active.experimentId,
    authMethod: active.authMethod,
    startedAt: new Date().toISOString(),
    startedAtMark: performance.now(),
  };
}

export function startPasswordTimer(): ResearchAttemptTimer | null {
  return startTimerFor(['PASSWORD', 'PASSWORD_TOTP']);
}

export function startTotpTimer(): ResearchAttemptTimer | null {
  return startTimerFor(['PASSWORD_TOTP']);
}

export function startPasskeyTimer(): ResearchAttemptTimer | null {
  return startTimerFor(['PASSKEY']);
}

export function timerMatchesMethod(
  timer: ResearchAttemptTimer | null,
  method: ResearchMethod,
): timer is ResearchAttemptTimer {
  return timer !== null && timer.authMethod === method;
}

export function finishResearchAttempt(
  timer: ResearchAttemptTimer,
  outcome: ResearchOutcome,
  errorCategory: ResearchErrorCategory | null,
): PendingResearchAttempt {
  const completedAt = new Date();
  const durationMs = Math.max(
    0,
    Math.min(
      MAX_DURATION_MS,
      Math.round(performance.now() - timer.startedAtMark),
    ),
  );

  const record: PendingResearchAttempt = {
    experimentId: timer.experimentId,
    clientAttemptId: createClientAttemptId(),
    authMethod: timer.authMethod,
    startedAt: timer.startedAt,
    completedAt: completedAt.toISOString(),
    durationMs,
    outcome,
    errorCategory,
  };

  enqueuePendingAttempt(record);

  return record;
}

export function enqueuePendingAttempt(attempt: PendingResearchAttempt) {
  const attempts = readPendingAttempts().filter(
    (entry) =>
      !(
        entry.clientAttemptId === attempt.clientAttemptId &&
        entry.experimentId === attempt.experimentId
      ),
  );

  attempts.push(attempt);

  if (attempts.length > MAX_PENDING_ATTEMPTS) {
    attempts.splice(0, attempts.length - MAX_PENDING_ATTEMPTS);
  }

  writePendingAttempts(attempts);
}

function removePendingAttempt(attempt: PendingResearchAttempt) {
  writePendingAttempts(
    readPendingAttempts().filter(
      (entry) =>
        !(
          entry.clientAttemptId === attempt.clientAttemptId &&
          entry.experimentId === attempt.experimentId
        ),
    ),
  );
}

function shouldDrop(error: ApiError): boolean {
  return (
    error.status === 400 ||
    error.status === 403 ||
    error.status === 404
  );
}

export function flushPendingAttempts(): Promise<FlushResearchResult> {
  if (flushInFlight !== null) {
    return flushInFlight;
  }

  flushInFlight = (async () => {
    let submitted = 0;
    let dropped = 0;

    const attempts = readPendingAttempts();

    for (const attempt of attempts) {
      try {
        await recordResearchAttempt(attempt.experimentId, {
          clientAttemptId: attempt.clientAttemptId,
          authMethod: attempt.authMethod,
          startedAt: attempt.startedAt,
          completedAt: attempt.completedAt,
          durationMs: attempt.durationMs,
          outcome: attempt.outcome,
          errorCategory: attempt.errorCategory,
        });
        submitted += 1;
        removePendingAttempt(attempt);
      } catch (error) {
        if (error instanceof ApiError && shouldDrop(error)) {
          dropped += 1;
          removePendingAttempt(attempt);
          continue;
        }

        break;
      }
    }

    return {
      submitted,
      dropped,
      pending: pendingAttemptCount(),
    };
  })().finally(() => {
    flushInFlight = null;
  });

  return flushInFlight;
}
