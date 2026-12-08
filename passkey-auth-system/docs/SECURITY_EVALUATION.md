# Security Evaluation

**Project:** Passkey Security Center (passkey-auth-system)  
**Evaluation date:** 3 December 2026  
**Evaluation type:** Local, reproducible security assessment of an academic research prototype  
**Scope:** Passkey/WebAuthn, password, password plus TOTP, sessions, API error handling, and research-data integrity

## 1. Objectives

This evaluation answers four questions:

1. Which security properties required by the project are actually implemented, rather than merely described?
2. Which properties are enforced by the WebAuthn protocol, which by application code, and which are not enforced?
3. What evidence supports each conclusion, and what remains untested?
4. Which weaknesses should be fixed before the prototype is described as a secure authentication system?

The evaluation is deliberately conservative. A control is marked as passing only when it is supported by an executed automated test or by a clearly identifiable implementation path. A control that was inspected only in source code is labelled as code review. A control that could not be exercised locally is labelled as not tested.

## 2. Scope and environment

### 2.1 In scope

- Passkey registration and authentication ceremonies.
- Challenge generation, expiry, single-use consumption, and verification.
- Relying-party identifier (RP ID) and origin validation.
- Credential ownership, user-handle checks, signature verification, and signature counters.
- Password hashing, password policy, generic errors, rate limiting, and password change.
- TOTP secret protection, verification, replay prevention, recovery codes, and disable protection.
- Session cookies, expiry, logout, revocation, ownership, CSRF, and invalidation after credential changes.
- API authorization, validation, error sanitisation, security-event logging, and information leakage.
- Research instrumentation, method attribution, timing validation, ownership, idempotency, and CSV export.

### 2.2 Out of scope

- Real phishing campaigns or social-engineering exercises.
- Attacks against third-party services, real mailboxes, or production infrastructure.
- Load, stress, or denial-of-service testing.
- Formal cryptographic proof, side-channel measurement, or timing benchmarks.
- Attestation-root trust, authenticator certification, or hardware tamper resistance.
- Production deployment, reverse-proxy configuration, secret management, backup, and monitoring.
- Performance comparison between authentication methods. Security results must not be interpreted as performance results.

### 2.3 Environment

| Component | Observed value |
| --- | --- |
| Operating system | Windows 10 (10.0.26300), x64 |
| Runtime | Node.js v26.13.1 |
| Package manager | npm 11.20.0 |
| Web framework | Express 5 |
| Frontend | React 19.3.1 with Vite 8.4.0 |
| Database | PostgreSQL 18 at `127.0.0.1:5433`, database `passkey_research` |
| Database container | `passkey-auth-postgres` (`postgres:18-alpine`, healthy) |
| Mail container | `passkey-auth-mailpit` (`axllent/mailpit:v1.34.0`, healthy) |
| WebAuthn server library | `@simplewebauthn/server` 14.1.0 |
| WebAuthn browser library | `@simplewebauthn/browser` 14.0.0 |
| API origin | `http://127.0.0.1:3000` |
| Frontend origin | `http://localhost:5173` |
| RP ID / expected origin | `localhost` / `http://localhost:5173` |

The test suite runs with `NODE_ENV=test`. Endpoint tests use mocked Prisma operations and synthetic, cryptographically valid WebAuthn fixtures. They do not write to the project database. The live database was inspected only with read-only checks.

### 2.4 Preservation constraints

No database reset, volume deletion, migration modification, or new migration was performed. No existing user, passkey, session, security event, experiment, or research attempt was deleted or updated. Existing authentication behaviour and the Frutiger Aero presentation were not changed.

The only code change was test infrastructure: `tests/helpers/webauthn-fixture.js` gained an assertion fixture, and `tests/passkey-authentication.test.js` was added. The evaluation document is new.

## 3. Methodology

The assessment combined four evidence sources:

1. **Source inspection.** Authentication handlers, security middleware, Prisma schema, applied migrations, configuration, and research export code were read directly.
2. **Automated endpoint tests.** The existing Node test suite was extended. Tests invoke the Express application through HTTP, use stateful Prisma mocks, and use the installed SimpleWebAuthn verifier for real signature checks.
3. **Static control mapping.** Each required control was mapped to a route, handler, database constraint, or client behaviour. A route that exists was not assumed to enforce a control.
4. **Read-only database verification.** Migration status, expected tables, and row counts were checked without modifying records.

### 3.1 Test execution

| Command | Result |
| --- | --- |
| `npm test` | 167 tests passed, 0 failed |
| `npm run typecheck` | Passed |
| `npm run build` | Passed; production bundle generated |
| `npm run db:status` | 6 migrations found; schema up to date |
| `npm run db:check` | Connection OK; 12/12 expected tables present |

The new passkey-authentication tests add eight cases: successful assertion, wrong origin, wrong RP ID, expired and reused challenges, cross-user user handle, substituted signature, revoked credential or disabled owner, and production cookie attributes.

### 3.2 Status definitions

| Status | Meaning |
| --- | --- |
| PASS | The control was exercised by an executed test, or by a test plus direct implementation evidence. |
| PARTIAL | Some required behaviour is present, but a material part is missing, limited, or only code-reviewed. |
| FAIL | The required behaviour is absent or contradicted by evidence. |
| NOT TESTED | The control could not be exercised in this environment, or was outside the authorised scope. |

### 3.3 Severity definitions

| Severity | Meaning in this prototype |
| --- | --- |
| High | Could realistically defeat authentication or expose reusable credentials in the intended deployment. |
| Medium | Meaningful weakness in defence, abuse resistance, session lifecycle, or research validity. |
| Low | Hardening, disclosure, documentation, or operational issue with limited direct impact. |

These labels are qualitative. No CVSS score or external benchmark was used.

## 4. Controls reviewed

### 4.1 Passkey and WebAuthn

- Registration challenges are 32 random bytes, stored server-side, bound to a user and ceremony, and consumed atomically before cryptographic verification.
- Authentication challenges are 32 random bytes, stored server-side, short-lived, and consumed atomically before verification.
- The server verifies the response type, challenge, exact origin, exact RP ID, user presence, user verification, credential identifier, public key, and signature through SimpleWebAuthn.
- Authentication is discoverable-credential based. If a `userHandle` is returned, it must equal the UUID bytes of the credential owner.
- Revoked credentials and disabled or deleted users are rejected before authentication succeeds.
- Signature counters are compared with the stored value and updated with a conditional database write. A regression is rejected and audited.
- Credential private keys are generated and retained by the authenticator. The server stores the credential ID, COSE public key, counter, and metadata only.
- Registration uses `attestationType: "none"` and does not evaluate authenticator trust.

### 4.2 Password baseline

- Passwords are hashed with Argon2id using 19,456 KiB memory, two iterations, parallelism one, and a 32-byte output.
- Unknown accounts and accounts without a password are verified against a dummy hash so that the password-checking path is still executed.
- Login failures return the same generic `INVALID_CREDENTIALS` response for unknown, inactive, passwordless, and wrong-password cases.
- Password policy requires 12 to 128 characters and rejects control characters.
- Per-email and per-IP failure limiters block repeated password failures for 15 minutes.
- Password change requires the current password, rehashes the new password, uses a compare-and-swap update, revokes other active sessions, and records a security event.
- Passwords, hashes, and password fields are excluded from responses and logs.

### 4.3 Password plus TOTP

- TOTP secrets are encrypted with AES-256-GCM using a fresh 12-byte nonce, a 16-byte authentication tag, and a key version.
- Codes follow RFC 6238 parameters: SHA-1, six digits, 30-second period, and a one-step acceptance window.
- A successful code advances `lastUsedStep` with a conditional update, preventing replay of the same or an older step.
- Login challenges are bound to a hashed cookie token, expire, are single-use, and enforce a maximum number of failed attempts.
- Recovery codes are generated as grouped random values, normalised, hashed with a 32-byte pepper, stored uniquely per user, and consumed atomically once.
- Recovery-code regeneration invalidates the previous set.
- Disabling TOTP requires an authenticated password account, the current password, a current TOTP code, CSRF protection, and explicit confirmation.
- TOTP login verification uses a CSRF token and per-user and per-IP failure limiters.

### 4.4 Sessions and CSRF

- Session tokens are 32 random bytes encoded as base64url. Only a SHA-256 hash is stored.
- The session cookie is `HttpOnly`, `SameSite=strict` by default, `Secure` in production, scoped to `/`, and time-limited.
- Sessions have a 30-minute idle timeout and an eight-hour absolute lifetime.
- Logout, single-session revocation, and all-other-session revocation validate ownership and require CSRF where a valid session exists.
- CSRF uses a double-submit cookie and header with canonical 32-byte tokens and a timing-safe comparison.
- Revoked, expired, idle-expired, disabled-user, and malformed sessions are rejected.
- Password change revokes other sessions but intentionally retains the current session.

### 4.5 API and error handling

- Protected routes use session validation before handler execution.
- Research and credential resources are scoped by the authenticated user identifier.
- Request bodies are parsed only as JSON; non-JSON content types are rejected.
- Errors use a stable envelope containing a code, a safe message, and a request identifier.
- Database errors become generic `503` responses. Unexpected exceptions are not returned with stack traces.
- Request logging records method, route pattern, status, duration, and request ID; it excludes bodies, query strings, emails, cookies, and credentials.
- Security events use an allowlist of event types and safe projections.

### 4.6 Research integrity

- Experiments and attempts are owned by the authenticated user.
- The server enforces that an attempt's method matches the experiment's method.
- Attempt timing is validated for non-negative duration, a 30-minute maximum, ordered timestamps, a five-minute wall-clock tolerance, and a start not earlier than the experiment.
- `clientAttemptId` makes submission idempotent for a given experiment.
- CSV export quotes values, escapes embedded quotes, prefixes formula-like values, and uses `en-US` UTC timestamps.
- Research records contain method, timing, outcome, error category, and identifiers only; no passwords, OTP codes, signatures, or session tokens are collected by the instrumentation.

## 5. Test cases and results

The table below reports representative executed tests. Test names are taken from the suite; the complete suite is in `tests/`.

### 5.1 Passkey and WebAuthn

| ID | Control | Evidence | Status |
| --- | --- | --- | --- |
| A1 | Valid assertion authenticates and creates a PASSKEY session | `passkey-authentication.test.js`: valid assertion test | PASS |
| A2 | Assertion counter advances | Same test; stored counter 5, assertion counter 6 | PASS |
| A3 | Wrong origin rejected | `passkey-authentication.test.js`: wrong-origin test | PASS |
| A4 | Wrong RP ID rejected | `passkey-authentication.test.js`: wrong-RP-ID test | PASS |
| A5 | Expired assertion challenge rejected | `passkey-authentication.test.js`: expired and reused test | PASS |
| A6 | Reused assertion challenge rejected | Same test; first success, second `400` | PASS |
| A7 | Cross-user user handle rejected | `passkey-authentication.test.js`: user-handle mismatch test | PASS |
| A8 | Substituted credential signature rejected | `passkey-authentication.test.js`: substituted-signature test | PASS |
| A9 | Revoked credential and disabled owner rejected | `passkey-authentication.test.js`: revoked/disabled test | PASS |
| A10 | Registration challenge is bound to user and ceremony | `passkey-registration-verification.test.js` | PASS |
| A11 | Registration wrong origin, wrong RP ID, wrong challenge, missing UV rejected | `passkey-registration-verification.test.js` | PASS |
| A12 | Counter regression audited | `credentials.test.js`: counter-regression test | PASS |
| A13 | Phishing resistance by origin and RP binding | A3, A4, A11; protocol behaviour | PASS |
| A14 | Authenticator attestation trust | No attestation policy; `attestationType: "none"` | NOT TESTED |
| A15 | Live Windows Hello or hardware authenticator | No interactive authenticator test was performed | NOT TESTED |
| A16 | Passkey option and verification abuse resistance | No limiter on either endpoint | FAIL |

### 5.2 Password

| ID | Control | Evidence | Status |
| --- | --- | --- | --- |
| B1 | Argon2id hashing and parameters | `password-auth.test.js`; `server/auth/password-hash.js` | PASS |
| B2 | Password policy | `password-auth.test.js`: weak-password rejection | PASS |
| B3 | Generic login error envelope | `password-auth.test.js`: unknown, wrong, inactive, passkey-only | PASS |
| B4 | Dummy hash for unknown or passwordless accounts | Source inspection; no timing measurement | PARTIAL |
| B5 | Per-email and per-IP failure limiting | `password-auth.test.js`: repeated failures | PASS |
| B6 | Persistent account lockout | Temporary in-memory block only | PARTIAL |
| B7 | Password-change validation and CSRF | `password-auth.test.js` | PASS |
| B8 | Other sessions revoked after password change | `password-auth.test.js` | PASS |
| B9 | No plaintext password storage, logging, or response leakage | `password-auth.test.js`; `registration.test.js` | PASS |
| B10 | Registration does not enumerate existing accounts | Duplicate email returns `409` | FAIL |

### 5.3 Password plus TOTP

| ID | Control | Evidence | Status |
| --- | --- | --- | --- |
| C1 | AES-256-GCM secret protection | `totp-crypto.test.js`: round-trip and tamper rejection | PASS |
| C2 | RFC 6238 code generation and window | `totp-crypto.test.js`: RFC vectors | PASS |
| C3 | Same-step and older-step replay rejected | `totp-crypto.test.js`; `totp-auth.test.js` | PASS |
| C4 | Login challenge expiry and single use | `totp-auth.test.js` | PASS |
| C5 | Failed-attempt bound and rate limiting | `totp-auth.test.js` | PASS |
| C6 | Recovery codes hashed, single-use, regenerated | `totp-auth.test.js` | PASS |
| C7 | Disable requires password, code, CSRF, confirmation | `totp-auth.test.js` | PASS |
| C8 | TOTP secret, code, and recovery values absent from output | `totp-auth.test.js`; `totp-crypto.test.js` | PASS |
| C9 | TOTP enrollment confirm requires password or rate limiting | Session and CSRF only; no password or limiter | PARTIAL |
| C10 | Recovery after loss of both TOTP device and recovery codes | No self-service path; no administrative recovery | NOT TESTED |

### 5.4 Sessions and CSRF

| ID | Control | Evidence | Status |
| --- | --- | --- | --- |
| D1 | HttpOnly session cookie | `session-management.test.js`; `passkey-authentication.test.js` | PASS |
| D2 | SameSite strict and Secure in production | Cookie tests; production-cookie test; `security-foundation.test.js` configuration test | PASS |
| D3 | Idle and absolute expiry | `session-management.test.js`; `auth-me.test.js` | PASS |
| D4 | Logout revokes and clears cookies | `session-management.test.js` | PASS |
| D5 | Revoke one and revoke others | `session-management.test.js` | PASS |
| D6 | Session ownership | `session-management.test.js` | PASS |
| D7 | CSRF double-submit and timing-safe comparison | `session-management.test.js`; `research.test.js` | PASS |
| D8 | Revoked session is blocked | `session-management.test.js`; `auth-me.test.js` | PASS |
| D9 | Session invalidation after password change | Other sessions revoked; current session retained | PASS |
| D10 | Session invalidation after passkey revocation or TOTP disable | No session revocation in either handler | FAIL |
| D11 | Session token rotation on password change | Current session token is retained | PARTIAL |

### 5.5 API, errors, and leakage

| ID | Control | Evidence | Status |
| --- | --- | --- | --- |
| E1 | Protected routes require a session | `research.test.js`; `credentials.test.js`; `session-management.test.js` | PASS |
| E2 | Resource ownership | Research, credential, and session tests | PASS |
| E3 | Input validation and exact-property checks | Research, registration, password, TOTP tests | PASS |
| E4 | CSRF on state-changing cookie routes | `research.test.js`; `session-management.test.js`; `totp-auth.test.js` | PASS |
| E5 | Stable status codes and generic errors | `security-foundation.test.js`; handler tests | PASS |
| E6 | Internal exceptions sanitised | `security-foundation.test.js`; registration tests | PASS |
| E7 | Request and error logs exclude secrets | `security-foundation.test.js`; `registration.test.js`; new passkey test | PASS |
| E8 | Rate limiting on every sensitive endpoint | Only password login and TOTP verification are limited | FAIL |
| E9 | Security-event logging with safe projection | `security-events.test.js` | PASS |
| E10 | JSON content-type requirement | `security-foundation.test.js`; `registration.test.js` | PASS |
| E11 | No stack traces or database details in responses | `security-foundation.test.js` | PASS |

### 5.6 Research integrity

| ID | Control | Evidence | Status |
| --- | --- | --- | --- |
| F1 | Experiment and attempt ownership | `research.test.js` | PASS |
| F2 | Attempt method matches experiment method | `research.test.js` | PASS |
| F3 | Duration, timestamp, outcome, and category validation | `research.test.js` | PASS |
| F4 | Duplicate `clientAttemptId` idempotency | `research.test.js` | PASS |
| F5 | CSV escaping and formula-injection prefix | `research.test.js`; `server/research/csv.js` | PASS |
| F6 | No secrets in research records | Instrumentation and export inspection | PASS |
| F7 | Existing research records preserved | Read-only row counts; no evaluation path writes to the live database | PASS |
| F8 | Attempts correspond to real server-side authentication events | Attempts are client-asserted metadata | FAIL |
| F9 | Experiment lifecycle is server-enforced | No start, stop, or lock transition | PARTIAL |

## 6. Findings

### F-01 Account enumeration through registration responses

| Field | Value |
| --- | --- |
| Area | Password / account registration |
| Classification | Confirmed vulnerability |
| Severity | Medium |
| Status | FAIL |
| Evidence | `server/auth/registration.js:67-70` and `server/auth/password.js:128-136` return `EMAIL_ALREADY_REGISTERED` (`409`) when the email exists. `tests/registration.test.js` and `tests/password-auth.test.js` confirm the distinct response. |
| Reproduction | Submit registration with a fresh email and then with an existing email in an isolated test database. The first returns `201`; the second returns `409`. |
| Expected | An unauthenticated registration flow should not reveal whether an email is registered, or should require an equivalent verification step for both outcomes. |
| Actual | The response status and error code distinguish existing from new accounts. |
| Impact | An attacker can test email addresses for membership. This complements password-rate limiting and can support targeted phishing or credential-stuffing preparation. |
| Remediation | Return a uniform accepted response and send a verification or continuation email for both new and existing addresses; defer the final registration decision to email ownership. If immediate account creation is retained, document the enumeration trade-off explicitly. |
| Residual note | The passkey enrollment-link endpoint already uses a generic `202` response and is not affected by this finding. |

### F-02 Incomplete abuse controls on authentication-sensitive endpoints

| Field | Value |
| --- | --- |
| Area | Passkey, registration, enrollment, password |
| Classification | Confirmed missing control by code review; no load test was run |
| Severity | Medium |
| Status | FAIL |
| Evidence | `server/app.js:258-342` exposes account registration, enrollment-link creation, passkey registration options/verify, and passkey login options/verify without a limiter. Limiters are created only inside `server/auth/password.js` and `server/auth/totp.js`. `server/auth/rate-limit.js:24` stores state in a process-local `Map`. |
| Reproduction | Send repeated `POST /api/auth/passkey/login/options` requests. Each request reaches challenge creation and returns a new ceremony; no `429` is produced. The same applies to enrollment-link and registration endpoints. |
| Expected | Sensitive endpoints should have bounded request rates, per-identity and per-network limits, and explicit handling for reverse proxies. |
| Actual | Only password login and TOTP verification are limited. Passkey, enrollment, and account registration are unbounded. Password registration performs Argon2id work before any limit is applied. |
| Impact | Unauthenticated clients can consume database rows and CPU, create unlimited enrollment emails, and repeatedly invoke password hashing. The in-memory limiter also resets on restart and is not shared across processes. `request.ip` is used without explicit `trust proxy` configuration, so deployment behind a proxy may collapse clients into one key or trust a spoofable value depending on deployment. |
| Remediation | Add shared rate limiting and cooldowns to enrollment, account registration, passkey options, and passkey verification; apply an Argon2 work budget; configure trusted proxies explicitly; use a shared store such as Redis for multi-instance deployment; add cleanup for expired grants and challenges. |
| Residual note | The absence of passkey rate limiting does not make online signature forgery practical. The immediate risk is resource exhaustion and email abuse, not password-style guessing. |

### F-03 Sessions survive passkey revocation and TOTP disable

| Field | Value |
| --- | --- |
| Area | Session lifecycle / credential changes |
| Classification | Confirmed by code review; no destructive live reproduction was performed |
| Severity | Medium |
| Status | FAIL for passkey and TOTP; password-change behaviour passes |
| Evidence | `server/auth/credentials.js:152-250` revokes the credential and writes an event but does not revoke sessions. `server/auth/totp.js:804-967` deletes TOTP credentials, login challenges, and recovery codes but does not revoke sessions. `server/auth/password.js:445-521` revokes other sessions after a password change. |
| Reproduction | Sign in, revoke a passkey or disable TOTP, then reuse the existing session cookie against `/api/auth/me` or another protected route. The session remains valid until logout, expiry, or revocation. |
| Expected | A security-sensitive credential change should at least offer immediate revocation of other sessions, and should revoke sessions associated with a removed authentication factor where that association is known. |
| Actual | Existing sessions are unaffected by passkey revocation or TOTP disable. Password change retains the current session and revokes only other sessions. |
| Impact | A user who removes a lost or compromised authenticator may still have an active browser session on an untrusted device. TOTP disable removes the second factor without invalidating sessions created before the change. |
| Remediation | Revoke all other sessions after passkey revocation and TOTP disable; consider rotating the current session token after password change; provide a visible "revoke all sessions" action after sensitive changes; retain the current session only with an explicit rationale. |
| Residual note | The current session is intentionally retained after password change to avoid logging the user out mid-flow. That is a usability decision, not a complete credential-change policy. |

### F-04 Research attempts are client-asserted metadata

| Field | Value |
| --- | --- |
| Area | Research integrity |
| Classification | Prototype limitation and confirmed design gap |
| Severity | Medium |
| Status | FAIL for server-verified attribution; PASS for metadata hygiene |
| Evidence | `server/auth/research.js:349-460` accepts client-supplied `clientAttemptId`, method, timestamps, duration, outcome, and error category. It validates consistency, ownership, and bounds, but does not correlate the attempt with a server-side authentication event or ceremony. |
| Reproduction | An authenticated user can submit an attempt with a plausible duration and outcome that was not produced by an actual authentication ceremony. The server will store it if the timing and method are consistent. |
| Expected | For a comparative study, attempt records should be tied to server-observed authentication events, or the interface should clearly state that records are self-reported and untrusted. |
| Actual | The endpoint trusts the client's account of what happened. It prevents malformed or mismatched records, but not fabricated or mislabelled ones. |
| Impact | Results can be padded, misclassified, or manipulated by a participant or by a compromised browser session. The CSV export is accurate for what was stored, but storage accuracy is not the same as measurement validity. |
| Remediation | Generate attempt records on the server at the point of authentication outcome, using server timestamps and server-observed result; or add a signed ceremony identifier and server-side completion event; or label the dataset as self-reported and require independent validation. Add an experiment lifecycle that prevents attempts after closure. |
| Residual note | This evaluation did not modify existing research records and did not generate synthetic results for the study. |

### F-05 Account creation does not prove email ownership

| Field | Value |
| --- | --- |
| Area | Account lifecycle / recovery |
| Classification | Prototype limitation |
| Severity | Medium |
| Status | PARTIAL |
| Evidence | `server/auth/registration.js:31-81` and `server/auth/password.js:83-145` create an account from an email address without a verification step. Passkey enrollment uses a bearer link sent by email; the token is hashed at rest but is not bound to a verified email session. |
| Reproduction | Register an address that the requester does not control. The account is created immediately. Request an enrollment link for that address and observe the generic response; in the local environment the link is delivered to Mailpit. |
| Expected | For a system intended to represent real users, account creation or credential enrollment should require proof of email control. |
| Actual | Email ownership is asserted by the requester. Mailpit is loopback-only and development-only, which limits accidental external abuse but does not establish identity. |
| Impact | Account squatting, misattribution of research participation, and enrollment-link interception if an email account is compromised. This is not a cryptographic failure of WebAuthn. |
| Remediation | Add expiring email verification before account activation or before credential enrollment; bind enrollment grants to a verified email session; add resend cooldowns and active-grant caps. |
| Residual note | The generic `202` enrollment response correctly avoids disclosing whether an account exists at that endpoint. |

### F-06 Enrollment logs expose account-state metadata

| Field | Value |
| --- | --- |
| Area | Logging |
| Classification | Confirmed low-severity information exposure |
| Severity | Low |
| Status | PARTIAL |
| Evidence | `server/auth/passkey-registration.js:244-250` logs `userFound`, `userStatus`, and `userDeleted` for ineligible enrollment requests. |
| Reproduction | Request an enrollment link for an unknown address and for a disabled address; compare the server log event fields. |
| Expected | Logs should contain a stable event category and request ID without account-state details that are unnecessary for operations. |
| Actual | Server-side logs reveal whether an account exists and whether it is disabled or deleted. Client responses remain generic. |
| Impact | Limited to readers of server logs. It is still avoidable metadata that could support account enumeration by an operator or a log compromise. |
| Remediation | Log only the event name and request ID, or aggregate the ineligible reason into a non-identifying category. |

### F-07 Stale security documentation and user-facing completion text

| Field | Value |
| --- | --- |
| Area | Documentation / accuracy |
| Classification | Documentation defect |
| Severity | Low |
| Status | FAIL |
| Evidence | `docs/SECURITY_DESIGN.md:5` and `:18-28` state that passkey login, password authentication, TOTP, sessions, and protected API authorization are not implemented. `src/pages/RegisterPage.tsx:104` tells the user that passkey login is not implemented. Both statements are contradicted by the current route table and tests. |
| Reproduction | Read the cited sections and compare them with `server/app.js` and the passing authentication tests. |
| Expected | Security documentation and success messages should describe the deployed system. |
| Actual | The documents describe an earlier phase. |
| Impact | Reviewers may underestimate implemented controls or misunderstand the prototype's state. This does not create a runtime vulnerability. |
| Remediation | Update `SECURITY_DESIGN.md` to the current architecture, or mark it explicitly as a historical phase document; update the registration success text to describe how to sign in with the new passkey. |

### F-08 Inherent passkey limitations not covered by this prototype

| Field | Value |
| --- | --- |
| Area | Passkey protocol / deployment |
| Classification | Untestable control and documented limitation |
| Severity | Low to Medium depending on deployment |
| Status | NOT TESTED / PARTIAL |
| Evidence | Registration uses `attestationType: "none"`. The server does not evaluate authenticator attestation roots or authenticator certification. Counter regression is detected, but synchronized passkeys and authenticators that always report zero cannot support reliable clone detection. The application does not implement a device-trust policy. |
| Reproduction | Not applicable in the local synthetic environment. A production assessment would require authenticator attestation data and a defined trust policy. |
| Expected | A high-assurance deployment should state whether attestation is required and how zero-counter or synchronized credentials are treated. |
| Actual | The prototype accepts any authenticator that produces a valid WebAuthn response and does not distinguish authenticator models or assurance levels. |
| Impact | The system cannot make claims about authenticator provenance, hardware protection, or clone detection for all passkey types. These are protocol and deployment limitations, not evidence that signature verification is broken. |
| Remediation | Document the accepted authenticator policy; if attestation is required, define trusted roots and validate attestation; treat zero-counter credentials as a separate risk category rather than a verification failure. |

### 6.1 Remediation status (added 2026-12-03, Task 7.1)

The original findings above are preserved as recorded. This addendum reports verified remediation status and points to the detailed evidence in `docs/SECURITY_REMEDIATION.md`. No migration was applied and no database data was modified during remediation.

| Finding | Status | Summary |
| --- | --- | --- |
| F-01 | Fixed | Both registration endpoints return an identical generic `202` for new and existing emails. Timing-based enumeration was not measured and is not claimed to be mitigated. |
| F-02 | Partially fixed | Process-local request limiting (`429` + `Retry-After`) now covers registration, enrollment, password login, TOTP verification, passkey options/verify, and authenticated mutations, keyed by IP plus identifier where available. Shared store, trusted-proxy configuration, Argon2 work budget, and cleanup jobs remain open. |
| F-03 | Fixed, policy documented | Passkey revocation, TOTP disable, and password change revoke other sessions and retain the current session; TOTP enrollment and recovery-code regeneration intentionally do not revoke. |
| F-04 | Proposal pending approval | Additive schema and complete migration SQL prepared in `docs/SECURITY_REMEDIATION.md` section 5. No migration created or applied. |
| F-05 | Proposal pending approval | Verification workflow, schema sketch, and policy decisions described in `docs/SECURITY_REMEDIATION.md` section 6. No partial implementation. |
| F-06 | Fixed | Ineligible-enrollment logs contain only the event name and request ID. |
| F-07 | Fixed | `SECURITY_DESIGN.md` and registration UI text now describe the implemented system. |
| F-08 | Documented | Attestation policy, counter behavior, synchronized passkeys, and out-of-scope assurance recorded in `SECURITY_DESIGN.md` section 8.3. |

Automated verification after remediation: `npm test` 177/177 pass, `npm run typecheck` clean, `npm run build` successful, `prisma migrate status` up to date (6 migrations). Live browser checks requiring Windows Hello remain unperformed and are listed as manual steps in `docs/SECURITY_REMEDIATION.md` section 11.

## 7. Comparative analysis

The comparison below uses the implementation and the executed tests. It does not use timing or usability measurements.

| Criterion | Password | Password plus TOTP | Passkey |
| --- | --- | --- | --- |
| Phishing resistance | Low. A password can be entered into a look-alike site and reused. | Low to moderate. TOTP is a second factor, but a real-time phishing proxy can relay both the password and the code. | High. The signature is bound to the RP ID and exact origin; wrong-origin and wrong-RP assertions are rejected in tests. |
| Credential replay resistance | Low. A stolen password is reusable until changed. | Moderate. The login challenge is single-use and TOTP replay is blocked, but a live phishing relay can still use a code once. | High. The challenge is single-use and the assertion is bound to it; reused challenges and substituted signatures are rejected. |
| Brute-force protection | Argon2id plus per-email and per-IP temporary limits; no persistent lockout; registration exposes account existence. | Password protection plus a five-attempt TOTP bound and per-user/per-IP limits. | No shared secret to guess, but options and verification endpoints have no application rate limit, so resource exhaustion is possible. |
| Credential-theft risk | The server stores an Argon2id hash, not plaintext. Database theft permits offline guessing; password reuse remains a risk. | Password hash plus an AES-256-GCM-protected TOTP secret; recovery codes are peppered hashes. A stolen active session still grants access. | The private key is not sent to the server. Server storage contains public keys and metadata. A stolen session cookie or a compromised unlocked device remains a risk. |
| MFA properties | Single factor. | Two factors: password and TOTP possession. The factors are independent, but both can be relayed by a real-time phishing proxy. | Possession of the authenticator plus local user verification, which is often a PIN or biometric. Synchronized passkeys complicate a strict hardware-bound MFA claim. |
| Session security | Shared session implementation: HttpOnly, SameSite strict, Secure in production, idle and absolute expiry, CSRF, revocation. | Same session implementation. | Same session implementation. Sessions are not revoked when a passkey is removed, and TOTP disable does not revoke sessions. |
| User interaction | Recall and type a password. | Type a password and a six-digit code. | Perform an authenticator gesture, often biometric or PIN; may involve a second device. |
| Recovery risk | No self-service password reset; change requires the current password. | Recovery codes are single-use and regeneration invalidates old codes; loss of both device and codes leaves no self-service path. | Multiple passkeys can be enrolled, but there is no self-service recovery if all are lost; the last active credential cannot be revoked, which protects against accidental lockout but also blocks removal of a compromised final credential. |

### 7.1 Phishing resistance versus MFA versus credential-theft resistance

These are different properties and should not be treated as synonyms.

- **Phishing resistance** is the ability of the authentication exchange to refuse a response produced for a different origin or relying party. Passkeys obtain this from WebAuthn's origin-bound challenge and signature verification. TOTP does not: a code is valid at any site that can relay it to the real server within its time window.
- **MFA** is the use of more than one independent factor. Password plus TOTP is MFA. A passkey with user verification normally combines possession of the authenticator with a local knowledge or inherence check, but the assurance depends on the authenticator and on whether the credential is synchronized. MFA does not automatically imply phishing resistance.
- **Credential-theft resistance** concerns what a thief can reuse after compromise. A password is directly reusable. A password hash is not directly reusable but can be attacked offline. A TOTP secret is encrypted at rest but must be decrypted by the server. A passkey private key is not transmitted to the server, so server compromise does not expose it; however, session-token theft and an unlocked device remain separate threats.

### 7.2 Protocol-provided versus application-provided protection

| Property | Provided primarily by | Application responsibility |
| --- | --- | --- |
| Origin and RP binding | WebAuthn client and server verification | Correct configuration, exact origin matching, rejecting unexpected metadata |
| Challenge freshness and replay resistance | WebAuthn challenge plus server storage | Random generation, short expiry, atomic single-use consumption, binding to ceremony/user |
| Signature verification | WebAuthn authenticator and SimpleWebAuthn verifier | Supplying the stored public key, checking response type and user verification, handling errors safely |
| Credential ownership | WebAuthn credential ID and user handle | Looking up the credential with its owner, rejecting mismatched user handles, rejecting revoked credentials |
| Clone detection | Authenticator signature counter | Comparing and updating counters atomically; documenting zero-counter and synchronized limitations |
| Phishing resistance | WebAuthn origin binding | Enforcing exact origin and RP ID; not disabling checks; protecting the session after authentication |
| Session security | Not provided by WebAuthn | Cookies, CSRF, expiry, revocation, session fixation resistance, invalidation after credential changes |
| Recovery | Not provided by WebAuthn | Recovery-code design, multiple-credential policy, account recovery, rate limiting |

## 8. Limitations of this evaluation

1. **Synthetic authenticators.** WebAuthn tests use generated P-256 keys and constructed authenticator data. They exercise the real server verifier, but they do not prove interoperability with Windows Hello, a phone, a security key, or a synchronized passkey provider.
2. **Mocked database.** Endpoint tests use stateful Prisma mocks. They test handler logic and SQL intent, not live PostgreSQL concurrency, constraint enforcement, or transaction isolation.
3. **No live browser ceremony.** No interactive platform-authenticator prompt was completed during this evaluation. The successful passkey test is a cryptographic fixture, not a claim that a physical authenticator worked.
4. **No timing measurement.** The dummy-hash path is present, but account-enumeration timing was not measured. Generic responses reduce obvious enumeration but do not prove timing equivalence.
5. **No denial-of-service test.** Missing rate limits were established by route and handler inspection. No load was generated, and no availability impact was measured.
6. **No attestation or authenticator trust test.** Attestation is disabled by design. The evaluation cannot assess hardware assurance or authenticator provenance.
7. **No production deployment test.** HTTPS, HSTS, reverse-proxy trust, distributed rate limiting, secret management, backup, and monitoring were not exercised.
8. **No external validation.** No third-party audit, certification, penetration test, or real phishing exercise supports these results.
9. **Security is not performance.** Duration fields and timing tolerances are research instrumentation. They do not measure security strength, and no conclusion about usability or speed is drawn here.

## 9. Recommendations

Priority order:

1. **Add abuse controls to every unauthenticated or expensive endpoint.** Cover account registration, enrollment-link creation, passkey registration options/verify, and passkey login options/verify. Apply per-IP, per-email, and per-session limits; add cooldowns; use a shared store for multi-process deployment; configure trusted proxies explicitly; and clean up expired challenges and grants.
2. **Reduce registration enumeration.** Return a uniform accepted response and prove email ownership before activating an account or issuing an enrollment capability.
3. **Complete credential-change session policy.** Revoke other sessions after passkey revocation and TOTP disable; offer a clear revoke-all action; consider rotating the current session after password change.
4. **Make research attribution trustworthy or explicitly self-reported.** Prefer server-generated attempts tied to authentication outcomes. If client instrumentation is retained, label the dataset accordingly and add a server-enforced experiment lifecycle.
5. **Update stale documentation and user-facing text.** Align `SECURITY_DESIGN.md` and the passkey registration success message with the implemented system.
6. **Remove avoidable account-state logging.** Do not log `userFound`, `userStatus`, or `userDeleted` for enrollment requests.
7. **Define authenticator assurance policy.** Document whether attestation is required, how synchronized passkeys are treated, and how zero-counter credentials affect clone-detection claims.
8. **Harden deployment.** Use a `__Host-` cookie prefix where compatible, enforce HTTPS and HSTS, define a Content Security Policy for the frontend, protect secret keys outside the repository, and monitor authentication failures and rate-limit events.
9. **Add live integration tests.** Perform a browser test with a real platform authenticator or security key, and a live PostgreSQL concurrency test, in an isolated environment.

## 10. Conclusion

The prototype implements the core WebAuthn verification path correctly enough to reject wrong origins, wrong RP IDs, invalid signatures, reused or expired challenges, cross-user user handles, revoked credentials, and disabled accounts in the executed tests. Password hashing uses Argon2id with a dummy-hash path and generic login errors. TOTP secrets are encrypted with AES-256-GCM, replay is blocked at the step level, recovery codes are single-use, and session cookies and CSRF protections are present.

The main weaknesses are not in the cryptographic verification of passkey assertions. They are in the surrounding system: account enumeration through registration responses, missing abuse controls on most authentication-sensitive endpoints, sessions that survive passkey revocation and TOTP disable, client-asserted research records that cannot prove what actually happened, unverified email ownership, and stale documentation. These are material for a system that will be used to compare authentication methods, because they affect both security claims and the trustworthiness of the collected data.

No migration was required. Existing database records were not modified. The full automated suite passes, TypeScript and the production build succeed, and the live database reports six up-to-date migrations and all twelve expected tables. A live authenticator ceremony remains untested and must not be reported as passed until it is performed and confirmed by the operator.

## Appendix A. Verification commands

```text
npm test
npm run typecheck
npm run build
npm run db:status
npm run db:check
```

Read-only data counts observed during the evaluation:

```text
users: 2
passkey_credentials: 3
sessions: 16
security_events: 30
research_experiments: 1
research_attempts: 1
```

These counts are an observation, not a guarantee that no other process writes to the database. They were collected with `SELECT COUNT(*)`-style Prisma reads and did not modify records.

## Appendix B. Manual live-authenticator test, if required

This test was not performed during the evaluation. To perform it safely:

1. Confirm the PostgreSQL and Mailpit containers are running and the database is not being reset.
2. Start the API with `npm run dev:server` and the frontend with `npm run dev`.
3. Create a test account through the registration page, or use an existing test account that is authorised for this purpose.
4. Request a passkey enrollment link and open it from the local Mailpit inbox at `http://127.0.0.1:8025`.
5. Complete the browser's platform-authenticator prompt, such as Windows Hello, when it appears.
6. Sign out, open the sign-in page, choose passkey login, and complete the prompt again.
7. Record only pass/fail observations. Do not copy cookies, challenge values, signatures, private keys, or OTP codes into notes, screenshots, logs, or the evaluation document.
8. If the prompt is cancelled or the platform authenticator is unavailable, record the result as cancelled or not tested. Do not convert it into a pass.
