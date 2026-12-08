# Security Remediation Report — Task 7.1

| Field | Value |
| --- | --- |
| Date | 2026-12-03 |
| Scope | Local "Passkey Security Center" research prototype |
| Source findings | `docs/SECURITY_EVALUATION.md`, sections 5–6 |
| Environment | Windows 10, Node.js v26.13.1, PostgreSQL 18 at `127.0.0.1:5433`, DB `passkey_research` |
| Database state | Unchanged: no migration applied, no reset, no volume deleted, no evaluation writes |

This report records the remediation work performed for Task 7.1, the verification evidence, and two items that are approval-gated: **F-04** (requires a schema change and complete migration SQL) and **F-05** (requires a new email workflow, database changes, and production email infrastructure). Neither F-04 nor F-05 has been implemented. No migration file was created for either item.

## 1. Result summary

| Finding | Status after Task 7.1 | Notes |
| --- | --- | --- |
| F-01 Account enumeration through registration responses | Fixed | Both registration endpoints now return one generic `202` body for new and existing emails. Timing was not measured and no timing claim is made. |
| F-02 Incomplete abuse controls | Partially fixed | Process-local request throttling added to all listed sensitive endpoints, keyed by IP plus identifier where one exists, with `429` + `Retry-After`. Shared store, trusted-proxy configuration, Argon2 work budget, and cleanup jobs remain open (infrastructure decisions). |
| F-03 Sessions survive passkey revocation and TOTP disable | Fixed, with documented policy | Passkey revocation, TOTP disable, and password change revoke other sessions and keep the current session. TOTP enrollment and recovery-code regeneration intentionally do not revoke; rationale recorded in `docs/SECURITY_DESIGN.md` section 8. |
| F-04 Research attempts are client-asserted metadata | Proposal — approval pending | Schema design and complete migration SQL below. No migration created or applied. |
| F-05 Account creation does not prove email ownership | Proposal — approval pending | Requires a verification workflow, schema change, and production email infrastructure. No partial implementation. |
| F-06 Enrollment logs expose account-state metadata | Fixed | Ineligible-enrollment log now contains only `event` and `requestId`. |
| F-07 Stale documentation and completion text | Fixed | `docs/SECURITY_DESIGN.md` and registration UI text updated to the implemented system. |
| F-08 Inherent passkey limitations | Documented | Attestation policy, counter behavior, synchronized passkeys, and out-of-scope assurance recorded in `docs/SECURITY_DESIGN.md` section 8.3. |

## 2. F-01 — Generic registration responses

**Original finding.** `409 EMAIL_ALREADY_REGISTERED` distinguished existing accounts from new ones at both password and passkey account registration.

**Root cause.** The handlers mapped the PostgreSQL unique violation (`users_email_key`) to a distinct error and the frontend rendered it.

**Changes.**

- [`server/auth/registration.js:7`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/auth/registration.js#L7) defines one shared message; lines 65–78 swallow only the email unique violation and always return `202 { status: "accepted", message }`. Non-unique database failures still return `503`.
- [`server/auth/password.js:41`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/auth/password.js#L41) and lines 127–145 apply the same rule after the Argon2id hash is computed.
- [`src/api/password.ts`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/src/api/password.ts) replaces the old account payload type with `{ status: 'accepted', message: string }` and validates both fields.
- [`src/pages/RegisterPage.tsx:203`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/src/pages/RegisterPage.tsx#L203) shows the neutral "Registration request accepted" outcome.

**Behavior preserved.** Account creation still occurs for new emails; duplicate submissions remain idempotent in effect (no second user, no second `USER_REGISTERED` event). Authorized authentication errors (validation, malformed input, database unavailable) are unchanged.

**Tests.**

- `tests/registration.test.js`: success and duplicate now expect `202` and the identical generic body; a dedicated test submits a new and an existing email and compares status and body; the internal-field and no-session tests expect `202`; the request log still records `202`.
- `tests/password-auth.test.js`: registration success uses the generic body; the duplicate test additionally asserts the original password hash is unchanged.

**Remaining risk.** The response is uniform, but the duplicate path does less work (no Argon2id hash and transaction) than the new-account path. Timing-based enumeration was **not measured**, so this report makes no timing-protection claim. Throughput-based enumeration is reduced by the registration request limiter (section 3), which is process-local.

## 3. F-02 — Request rate limiting on sensitive endpoints

**Original finding.** Only password login and TOTP verification had application limiters; registration, enrollment, and passkey ceremonies were unbounded and password registration hashed before any limit.

**Root cause.** Limiters were constructed inside individual handler modules with per-identifier state only; there was no application-level request throttle and no IP+named-key policy.

**Changes.**

- New module [`server/security/request-rate-limit.js`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/security/request-rate-limit.js): fixed-window limiter with SHA-256-hashed keys, a `Map` bounded by `maxEntries` (10,000), `check`/`record`/`reset`, and `createRateLimitMiddleware`. Keys are built from the client address and, where available, a request identifier, and each part is hashed so raw emails, ceremony IDs, and challenge tokens are never held as map keys.
- [`server/security/config.js:264`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/security/config.js#L264): frozen `rateLimits` block (15-minute window).
- [`server/security/errors.js:112`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/security/errors.js#L112): `RateLimitedError` returns `429 RATE_LIMITED` inside the standard error envelope.
- [`server/app.js:45-146`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L45): seven limiters created from merged config (tests may override via `rateLimits`); middleware attached to the routes listed below.

| Endpoint | Limit (15 min) | Key | Route wiring |
| --- | --- | --- | --- |
| `POST /api/auth/password/register` | 20 | IP + email | [`server/app.js:375`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L375) |
| `POST /api/auth/password/login` | 60 | IP + email | [`server/app.js:381`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L381) |
| `POST /api/auth/password/totp/verify` | 40 | IP + TOTP challenge cookie | [`server/app.js:395`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L395) |
| `POST /api/auth/register` | 20 | IP + email | [`server/app.js:439`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L439) |
| `POST /api/auth/passkey/enrollment-links` | 20 | IP + email | [`server/app.js:445`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L445) |
| `POST /api/auth/passkey/registration/options` | 60 | IP | [`server/app.js:451`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L451) |
| `POST /api/auth/passkey/registration/verify` | 60 | IP + ceremony ID | [`server/app.js:457`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L457) |
| `POST /api/auth/passkey/login/options` | 60 | IP | [`server/app.js:463`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L463) |
| `POST /api/auth/passkey/login/verify` | 60 | IP + ceremony ID | [`server/app.js:469`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L469) |
| Auth mutations (password change, TOTP enroll/confirm/disable/regenerate, credential rename/revoke, session revoke) | 120 | user ID + IP | [`server/app.js:294`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/app.js#L294)–324, 388–432 |

**Design points.**

- Requests are checked against **both** the IP-derived and the identifier-derived key when an identifier is present, so rotating the email, ceremony ID, or challenge does not bypass the IP budget.
- A limited request produces `429` with `Retry-After` (whole seconds, the maximum remaining time across keys) and the standard `{ error: { code, message, requestId } }` envelope; the body does not reveal the identifier or account state.
- The limiter runs before the handler, including before Argon2id hashing for password registration.
- The request limiter is a **request throttle**, distinct from the existing credential-failure limiter in `server/auth/rate-limit.js`. Successful authentication still resets the credential-failure counters; a regression test proves the reset (`tests/password-auth.test.js`, "successful sign-in resets the credential failure limiter").

**Tests.** `tests/rate-limit.test.js` (8 tests): fixed-window unit behavior; IP key blocks varying identifiers; identifier key blocks varying IPs; registration `202/202/429`; enrollment `202/202/429`; passkey login options `200/200/429`; TOTP verify first two not limited and third `429`; `429` contains only safe fields plus `Retry-After` and no email.

**Documented limitation (not fixed).** State is per Node process. Limits reset on restart, do not apply across instances, and are not shared with other processes. `request.ip` depends on the deployment's `trust proxy` configuration, which this prototype does not set; behind a proxy this can collapse clients into one key or trust a forwarded value. A shared store (for example Redis), explicit trusted-proxy configuration, a persistent Argon2 work budget, and scheduled cleanup of expired grants/challenges remain infrastructure-level work. These limitations are also recorded in `docs/SECURITY_DESIGN.md` section 1.

## 4. F-03 — Session invalidation on credential changes

**Original finding.** Passkey revocation and TOTP disable left all existing sessions valid; password change already revoked other sessions.

**Root cause.** Credential handlers updated their own tables and wrote events but never queried or revoked sessions.

**Changes.**

- [`server/auth/session.js:85`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/auth/session.js#L85): exported `revokeOtherSessions(transaction, { userId, currentSessionId, reasonCode })`. It finds active, non-expired, non-idle-expired sessions for the same user excluding the current one, sets `revokedAt` and `revocationReason = CREDENTIAL_CHANGED`, and writes one `SESSION_REVOKED` event per revoked session with the supplied reason code. Runs inside the caller's transaction.
- [`server/auth/credentials.js:226`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/auth/credentials.js#L226): passkey revocation calls it with `PASSKEY_REVOKED` before the `PASSKEY_REVOKED` event.
- [`server/auth/totp.js:937`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/auth/totp.js#L937): TOTP disable calls it with `TOTP_DISABLED`.
- [`server/auth/password.js:462`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/auth/password.js#L462): password change now uses the shared helper with `PASSWORD_CHANGED`.

**Session policy (implemented and documented in `docs/SECURITY_DESIGN.md` section 8).**

| Event | Other sessions | Current session | Recorded |
| --- | --- | --- | --- |
| Password change | Revoked | Kept | `PASSWORD_CHANGED`, `SESSION_REVOKED` (`PASSWORD_CHANGED`) |
| Passkey revoked | Revoked | Kept | `PASSKEY_REVOKED`, `SESSION_REVOKED` (`PASSKEY_REVOKED`) |
| TOTP disabled | Revoked | Kept | `TOTP_DISABLED`, `SESSION_REVOKED` (`TOTP_DISABLED`) |
| TOTP enrollment confirmed | Not revoked | Kept | `TOTP_ENABLED` |
| Recovery codes regenerated | Not revoked | Kept | `RECOVERY_CODES_REGENERATED` |
| Passkey renamed | Not revoked | Kept | No revocation event |

The current session is intentionally retained because these actions are CSRF-protected and require re-authentication (password change and TOTP disable) in the same request; logging the actor out mid-flow would break the workflow without a usability benefit. Recovery-code regeneration is explicitly non-revoking because the codes are an alternate recovery path, not an active authenticator. No global logout was introduced.

**Tests.**

- `tests/credentials.test.js`: revoking a passkey revokes another same-user session (`CREDENTIAL_CHANGED`), keeps the current session active, leaves a foreign user's session untouched, and emits the `SESSION_REVOKED` event.
- `tests/totp-auth.test.js`: TOTP disable revokes the second same-user session, keeps the current session, ignores the foreign session, and records one `SESSION_REVOKED` event with reason code `TOTP_DISABLED`.
- `tests/password-auth.test.js` and existing session tests cover password change and CSRF behavior.

**Remaining risk.** The current session token is not rotated after a password change, and there is no dedicated "sign out everywhere" button beyond existing per-session revocation. Neither was required to close F-03; both are recorded in `docs/SECURITY_DESIGN.md`.

## 5. F-04 — Server-verified research attempts (PROPOSAL, APPROVAL REQUIRED)

**Status:** proposal only. **No schema change, migration file, or application change was made.** Per the Task 7.1 gate, this section presents the schema, the complete migration SQL, compatibility/data-preservation impact, and stops for explicit approval.

### 5.1 Problem and goal

`POST /api/research/experiments/:experimentId/attempts` currently accepts client-supplied `clientAttemptId`, method, timestamps, duration, outcome, and error category. The server validates shape, ownership, method match, and timing bounds, but it cannot tell whether a real authentication ceremony produced the record. The goal is to let the server create the attempt record at the point where it observes the terminal authentication outcome, with server timestamps and server-observed result, while preserving the existing client-reported path and every existing row.

### 5.2 Proposed Prisma schema changes (additive)

```prisma
enum ResearchObservationSource {
  CLIENT_REPORTED
  SERVER_VERIFIED
}

model ResearchAttemptSession {
  id                String                    @id @default(dbgenerated("gen_random_uuid()")) @db.Uuid
  experimentId      String                    @map("experiment_id") @db.Uuid
  userId            String                    @map("user_id") @db.Uuid
  authMethod        AuthMethod                @map("auth_method")
  clientRequestId   String                    @map("client_request_id") @db.Uuid
  observationSource ResearchObservationSource @default(CLIENT_REPORTED) @map("observation_source")
  startedAt         DateTime                  @map("started_at") @db.Timestamptz(3)
  expiresAt         DateTime                  @map("expires_at") @db.Timestamptz(3)
  completedAt       DateTime?                 @map("completed_at") @db.Timestamptz(3)
  outcome           ResearchAttemptOutcome?
  errorCategory     ResearchErrorCategory?    @map("error_category")
  createdAt         DateTime                  @default(now()) @map("created_at") @db.Timestamptz(3)

  experiment ResearchExperiment @relation(fields: [experimentId, userId, authMethod], references: [id, userId, authMethod], onDelete: Restrict)
  attempt    ResearchAttempt?

  @@unique([experimentId, clientRequestId])
  @@index([userId, startedAt])
  @@index([expiresAt])
  @@map("research_attempt_sessions")
}

model ResearchAttempt {
  // existing fields unchanged
  attemptSessionId   String?                   @unique @map("attempt_session_id") @db.Uuid
  securityEventId    String?                   @map("security_event_id") @db.Uuid
  observationSource  ResearchObservationSource @default(CLIENT_REPORTED) @map("observation_source")
  serverDurationMs   Int?                      @map("server_duration_ms")

  attemptSession ResearchAttemptSession? @relation(fields: [attemptSessionId], references: [id], onDelete: Restrict)
  securityEvent  SecurityEvent?          @relation(fields: [securityEventId], references: [id], onDelete: Restrict)
}

model ResearchExperiment {
  // existing fields unchanged
  attemptSessions ResearchAttemptSession[]
}

model SecurityEvent {
  // existing fields unchanged
  researchAttempt ResearchAttempt?
}
```

### 5.3 Complete proposed migration SQL

Proposed file: `prisma/migrations/20261204090000_add_research_attempt_sessions/migration.sql`. Not created.

```sql
-- CreateEnum
CREATE TYPE "ResearchObservationSource" AS ENUM ('CLIENT_REPORTED', 'SERVER_VERIFIED');

-- CreateTable
CREATE TABLE "research_attempt_sessions" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "experiment_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "auth_method" "AuthMethod" NOT NULL,
    "client_request_id" UUID NOT NULL,
    "observation_source" "ResearchObservationSource" NOT NULL DEFAULT 'CLIENT_REPORTED',
    "started_at" TIMESTAMPTZ(3) NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "completed_at" TIMESTAMPTZ(3),
    "outcome" "ResearchAttemptOutcome",
    "error_category" "ResearchErrorCategory",
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "research_attempt_sessions_pkey" PRIMARY KEY ("id")
);

-- AlterTable (nullable or defaulted columns only; no table rewrite)
ALTER TABLE "research_attempts"
  ADD COLUMN "attempt_session_id" UUID,
  ADD COLUMN "security_event_id" UUID,
  ADD COLUMN "observation_source" "ResearchObservationSource" NOT NULL DEFAULT 'CLIENT_REPORTED',
  ADD COLUMN "server_duration_ms" INTEGER;

-- CreateIndex
CREATE UNIQUE INDEX "research_attempt_sessions_experiment_id_client_request_id_key"
  ON "research_attempt_sessions"("experiment_id", "client_request_id");
CREATE INDEX "research_attempt_sessions_user_id_started_at_idx"
  ON "research_attempt_sessions"("user_id", "started_at");
CREATE INDEX "research_attempt_sessions_expires_at_idx"
  ON "research_attempt_sessions"("expires_at");
CREATE UNIQUE INDEX "research_attempts_attempt_session_id_key"
  ON "research_attempts"("attempt_session_id");
CREATE INDEX "research_attempts_security_event_id_idx"
  ON "research_attempts"("security_event_id");

-- AddForeignKey
ALTER TABLE "research_attempt_sessions"
  ADD CONSTRAINT "research_attempt_sessions_user_id_fkey"
    FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "research_attempt_sessions"
  ADD CONSTRAINT "research_attempt_sessions_experiment_id_user_id_auth_method_fkey"
    FOREIGN KEY ("experiment_id", "user_id", "auth_method")
    REFERENCES "research_experiments"("id", "user_id", "auth_method") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "research_attempts"
  ADD CONSTRAINT "research_attempts_attempt_session_id_fkey"
    FOREIGN KEY ("attempt_session_id") REFERENCES "research_attempt_sessions"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "research_attempts"
  ADD CONSTRAINT "research_attempts_security_event_id_fkey"
    FOREIGN KEY ("security_event_id") REFERENCES "security_events"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddCheckConstraint
ALTER TABLE "research_attempt_sessions"
  ADD CONSTRAINT "research_attempt_sessions_time_order_check"
    CHECK ("completed_at" IS NULL OR "completed_at" >= "started_at"),
  ADD CONSTRAINT "research_attempt_sessions_expiry_check"
    CHECK ("expires_at" > "started_at"),
  ADD CONSTRAINT "research_attempt_sessions_completion_check"
    CHECK (("completed_at" IS NULL) = ("outcome" IS NULL)),
  ADD CONSTRAINT "research_attempt_sessions_success_category_check"
    CHECK ("outcome" IS DISTINCT FROM 'SUCCESS' OR "error_category" IS NULL);

ALTER TABLE "research_attempts"
  ADD CONSTRAINT "research_attempts_server_duration_check"
    CHECK ("server_duration_ms" IS NULL OR ("server_duration_ms" >= 0 AND "server_duration_ms" <= 1800000)),
  ADD CONSTRAINT "research_attempts_verified_session_check"
    CHECK (("attempt_session_id" IS NULL) = ("observation_source" = 'CLIENT_REPORTED'));
```

### 5.4 Compatibility and data preservation

- **Additive only.** No column is dropped, renamed, retyped, or backfilled; no existing index, constraint, or row is modified. Existing research attempts keep every current value.
- **Existing rows:** `attempt_session_id`, `security_event_id`, and `server_duration_ms` become `NULL`; `observation_source` takes the constant default `CLIENT_REPORTED`. The new check constraints therefore pass validation against current data.
- **No table rewrite:** adding nullable columns and a column with a constant default is metadata-only on PostgreSQL 11+ (the database is PostgreSQL 18).
- **Application compatibility:** existing inserts omit the new columns and still succeed; existing selects name their fields explicitly and are unaffected. The current client-reported endpoint and CSV/dashboard behavior continue to work unchanged, even before the instrumentation described in 5.5 ships.
- **ForeignKey scope:** both foreign keys use `ON DELETE RESTRICT`, matching the existing research and security-event relations, so no cascade deletion of research data is introduced.
- **Analytical impact:** mixed data sets must be filtered or partitioned by `observation_source`; existing analyses remain valid only as client-reported data.
- **Authorization to apply:** the migration must not be applied until the user explicitly approves this SQL. It would be applied with `prisma migrate deploy` after review, followed by `prisma generate` and the verification described in section 7.

### 5.5 Planned application behavior after approval (not implemented)

1. **Start endpoint:** `POST /api/research/experiments/:experimentId/attempt-sessions` with `{ clientRequestId, authMethod }`. Authenticated; ownership and method-match enforced; `startedAt` and `expiresAt` (started + 10 minutes) are server-generated; idempotent on `(experimentId, clientRequestId)`; protected by the authenticated-mutation limiter; returns `{ attemptSessionId, startedAt, expiresAt }`.
2. **Instrumented ceremonies:** password login, TOTP verification, and passkey login verification accept an optional `researchAttemptSessionId`. On the terminal outcome, inside the existing transaction that writes the security event, the server:
   - validates the attempt session belongs to the same user and method and is unexpired and incomplete;
   - completes the session with server `completedAt`, `outcome`, and `errorCategory`;
   - inserts the `ResearchAttempt` with `attemptSessionId`, `securityEventId` (the terminal event), `observationSource = SERVER_VERIFIED`, `startedAt`/`completedAt` from the server clock, `durationMs` = server-observed duration, and `serverDurationMs` equal to it.
3. **Client-reported path:** the existing `POST .../attempts` endpoint remains for backward compatibility and writes `observation_source = CLIENT_REPORTED` with no session link.
4. **Dashboard/CSV:** add an `observationSource` column and filter so the study can separate verified from self-reported records. Update `docs/RESEARCH_METHODOLOGY.md` to state which fields are server-observed.
5. **Failure semantics:** if the attempt session is missing, expired, foreign, or already complete, the authentication result is unaffected; the research record is simply not created, and a safe operational log event is written without secrets.

### 5.6 Residual risks of the proposal

- Server-verified timing measures server-observed request duration; it is not a measure of human interaction time and should be labeled as such.
- The design removes fabricated outcomes from the instrumented path but does not prevent a participant from abandoning and restarting ceremonies or sharing a device.
- Attempt-session IDs must be treated as capabilities: unguessable, single-use, short-lived, and never logged or placed in URLs.

### 5.7 Rollback

Prisma Migrate has no automatic down migration. A manual rollback would be:

```sql
ALTER TABLE "research_attempts" DROP CONSTRAINT "research_attempts_verified_session_check";
ALTER TABLE "research_attempts" DROP CONSTRAINT "research_attempts_server_duration_check";
ALTER TABLE "research_attempts" DROP CONSTRAINT "research_attempts_security_event_id_fkey";
ALTER TABLE "research_attempts" DROP CONSTRAINT "research_attempts_attempt_session_id_fkey";
DROP INDEX "research_attempts_security_event_id_idx";
DROP INDEX "research_attempts_attempt_session_id_key";
ALTER TABLE "research_attempts"
  DROP COLUMN "server_duration_ms",
  DROP COLUMN "observation_source",
  DROP COLUMN "security_event_id",
  DROP COLUMN "attempt_session_id";
DROP TABLE "research_attempt_sessions";
DROP TYPE "ResearchObservationSource";
```

Rollback would discard only data written to the new columns; all pre-existing research data is untouched.

## 6. F-05 — Email ownership verification (PROPOSAL, APPROVAL REQUIRED)

**Status:** proposal only. No verification workflow, schema change, or partial mechanism was implemented.

### 6.1 Current limitation

Account creation accepts the asserted email immediately (`server/auth/registration.js:50-63`, `server/auth/password.js:104-126`). Passkey enrollment sends a bearer link through Mailpit; the token is hashed at rest and single-use, but it is not bound to a verified email identity. Mailpit is loopback-only and development-only. This is documented in `docs/SECURITY_DESIGN.md` section 1 ("not implemented: production email delivery and email ownership verification").

### 6.2 Why it cannot be implemented in this task

A correct fix requires all of the following, which is a new workflow rather than a patch: new persistent state, an email-delivery path that works outside the loopback development environment, changes to both registration flows, gating rules for sign-in and enrollment, new UI, and a decision about existing users. Implementing a subset would create a misleading half-verification state.

### 6.3 Proposed design (for approval)

**Schema (additive; full SQL will be prepared as a separate gate if this design is approved):**

- `users.email_verified_at TIMESTAMPTZ(3) NULL`.
- `email_verification_tokens(id UUID PK, user_id UUID FK RESTRICT, token_hash BYTEA UNIQUE, created_at, expires_at, consumed_at)` with indexes on `(user_id, consumed_at, expires_at)` and `(expires_at)`.
- New `SecurityEventType` values: `EMAIL_VERIFICATION_SENT`, `EMAIL_VERIFIED`, `EMAIL_VERIFICATION_FAILED`.

**Workflow:**

1. Registration (password and passkey) creates the user and a single-use verification token (SHA-256 hash at rest, 24-hour expiry, resend cooldown and per-account cap).
2. A verification link is emailed. Development uses Mailpit; production requires an SMTP provider or equivalent external infrastructure.
3. `POST /api/auth/email/verify` consumes the token, sets `email_verified_at`, records the event, and invalidates other outstanding tokens.
4. **Policy decision required:** (A) block password sign-in and enrollment until verified, or (B) allow sign-in but require verification before passkey enrollment, research participation, or credential changes. Option A is stricter but changes the comparison baseline and can lock out existing accounts.
5. Enrollment grants are issued only for verified addresses and remain hashed and single-use.
6. **Existing users:** the 2 current accounts have `email_verified_at = NULL`. They must either be backfilled as verified (an explicit, audited administrative decision) or be required to verify. Silent backfilling or silent lockout is not acceptable; research continuity depends on this choice.

**Impact:** additive schema, no changes to existing columns; behavior change for registration and login gating; new rate limiting for send/verify; new frontend pages. The exact migration SQL, data-backfill decision, and infrastructure choice will be presented for approval before any implementation.

## 7. F-06 — Enrollment log hygiene

**Changes.** [`server/auth/passkey-registration.js:245`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/server/auth/passkey-registration.js#L245) now logs only `{ event: 'enrollment_user_ineligible', requestId }`. `userFound`, `userStatus`, and `userDeleted` were removed. No secrets or identifiers are logged.

**Tests.** `tests/passkey-enrollment.test.js` captures the log entries for disabled and deleted accounts, asserts the exact two-entry payload, and asserts the serialized output contains none of the removed field names.

## 8. F-07 — Documentation and UI accuracy

**Changes.**

- `docs/SECURITY_DESIGN.md` section 1 now states that password, password+TOTP, and passkey sign-in are implemented with sessions, CSRF, rate limiting, and research instrumentation, and lists what remains unimplemented (production email, shared limiter store, attestation trust policy, email verification, real-authenticator automation, production hardening). Sections 7, 8, 10, and 11 were corrected accordingly.
- [`src/pages/RegisterPage.tsx:104`](file:///C:/Users/alfiy/OneDrive/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/passkey-auth-system/src/pages/RegisterPage.tsx#L104) now says: "Your passkey was registered. You can now sign in with this passkey."

No production-readiness claim is made anywhere.

## 9. F-08 — Authenticator assurance documentation

`docs/SECURITY_DESIGN.md` section 8.3 now records: registration uses `attestationType: "none"`; no attestation trust policy or allow-list exists; the signature counter is checked on a best-effort basis; synchronized passkeys may report zero or non-monotonic counters, which is not treated as verification failure; authenticator provenance, hardware protection, and clone detection for all passkey types are out of scope. No restrictive counter policy was added because it would break legitimate Windows Hello and synchronized-passkey use without a trust policy to distinguish the causes.

## 10. Verification performed (2026-12-03)

| Check | Command | Result |
| --- | --- | --- |
| Automated tests | `npm test` | 177 tests, 177 pass, 0 fail |
| TypeScript | `npm run typecheck` | Clean |
| Production build | `npm run build` | Success (Vite 8.4.0, 68 modules) |
| Migration status | `npx prisma migrate status` | 6 migrations, database schema up to date |
| Row counts | read-only `psql` query | users 2, passkeys 3, sessions 16, security_events 30, experiments 1, attempts 1 |
| No evaluation writes | newest timestamps per table | All predate the test runs; tests use mocked Prisma |
| Secret handling | response/log assertions in tests | `429` and error envelopes expose only `code`, `message`, `requestId`; request logs exclude bodies, credentials, and identifiers |
| UI design | diff review | Only `RegisterPage` text and the password API client changed; no CSS, layout, or design-system file was modified |

**Not claimed:** this session did not execute a live browser authentication flow against the running stack, because sign-in requires credentials or a Windows Hello gesture that only the user can perform, and live registration would add test accounts to the study database.

## 11. Manual verification required (user action)

These checks require Windows Hello or account credentials. They have **not** been performed in this session and must not be reported as passed until you confirm them.

1. Start infrastructure: `docker start passkey-auth-postgres passkey-auth-mailpit` (or `docker compose up -d`); confirm both are healthy with `docker ps`.
2. Start the API and frontend in separate terminals: `npm run dev:server` and `npm run dev`.
3. Open `http://localhost:5173` in the browser.
4. **Password sign-in:** sign in with an existing password account. Expect the dashboard.
5. **Password + TOTP:** sign in with an account that has TOTP enabled; confirm the second-factor step and a successful session.
6. **Passkey sign-in:** sign in with a passkey and complete the Windows Hello prompt. Expect the dashboard with the passkey method recorded.
7. **Logout:** sign out and confirm `/api/auth/me` returns unauthenticated.
8. **Passkey revocation policy:** with two sessions open (for example a normal window and a private window) for the same user, revoke a passkey in one and confirm the other session is signed out while the acting session remains signed in.
9. **TOTP disable policy:** repeat the two-session check after disabling TOTP; the other session should be signed out and the acting session retained.
10. **Password change policy:** repeat after changing the password; other sessions should be signed out.
11. **Registration response:** on `/register`, submit a new email and an already-registered email in turn; both should display the same "Registration request accepted" outcome.

If any step fails or cannot be completed, report the step and observed behavior so the policy can be re-checked against the code before any further change.

## 12. Unfixed findings and open items

| Item | Why it remains open |
| --- | --- |
| F-02 shared state, trusted proxy, Argon2 budget, cleanup jobs | Requires infrastructure decisions (Redis or equivalent, proxy topology, scheduler) that are outside a code-only remediation. Current process-local behavior is documented, not hidden. |
| F-04 server-verified attempts | Awaiting explicit approval of the schema and SQL in section 5. |
| F-05 email ownership | Awaiting approval of the workflow and policy decision in section 6; requires production email infrastructure. |
| F-08 attestation/assurance | Out of scope for the prototype; documented rather than approximated. |
| Manual browser verification | Requires user interaction; instructions in section 11. |

No migration was applied. No database reset or volume deletion was performed. No existing research data was modified. No secrets were collected, logged, or returned.
