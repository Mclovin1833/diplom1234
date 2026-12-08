# Security Design

## 1. Scope and current status

The project is a local research prototype that compares three sign-in methods: WebAuthn/passkeys, password, and password plus TOTP. All three methods are implemented server-side, and authenticated users can manage sessions, passkeys, TOTP, and research experiments.

Implemented:

- Express security configuration, validation, request IDs, safe logging, error handling, body limits, and baseline headers.
- Email-based account creation with a uniform generic response for new and existing addresses.
- Password registration and Argon2id password sign-in.
- Email-triggered passkey enrollment grants.
- WebAuthn registration and authentication option generation.
- PostgreSQL-backed registration and authentication challenges with atomic single-use consumption.
- Real registration- and authentication-response verification with SimpleWebAuthn.
- Persistence of verified public-key credentials and authenticator metadata.
- Passkey sign-in with origin, RP ID, challenge, user-handle, signature, and counter checks.
- Hashed server-side sessions, HttpOnly cookies, CSRF protection, idle and absolute expiry, logout, and session management.
- Password-plus-TOTP sign-in with encrypted TOTP secrets and peppered recovery codes.
- Process-local request rate limiting for registration, enrollment, passkey ceremonies, password sign-in, TOTP verification, and authenticated credential changes.
- A React UI for registration, all sign-in paths, account management, and the research dashboard.

Not implemented or not verified:

- Production email delivery (Mailpit is used locally).
- A shared rate-limit store for multi-instance deployments; limits are process-local.
- Attestation trust policy or authenticator allow-listing.
- Email ownership verification for account recovery or enrollment authorization.
- Automated compatibility testing against a specific real authenticator; manual Windows Hello verification is still required.
- Production deployment hardening (TLS termination, secret management, monitoring, backups).

The migrations required by these features have been applied to the local development database. Automated tests use mocked Prisma operations and real cryptographic WebAuthn fixtures; they do not prove live PostgreSQL concurrency or real-authenticator compatibility.

## 2. Enrollment grant architecture

`POST /api/auth/passkey/enrollment-links` accepts exactly `{ "email": "..." }`.

For every valid request, including unknown or ineligible accounts, the API returns HTTP `202` with the same message:

```json
{
  "message": "If an eligible account exists, an enrollment link has been sent."
}
```

For an eligible account, the server:

1. Normalizes the email and confirms that the user is `ACTIVE` and not soft-deleted.
2. Generates 32 cryptographically random bytes and encodes them as a 43-character base64url token.
3. Stores only the SHA-256 hash of the token string in `passkey_enrollment_grants`.
4. Stores the user association, creation time, expiry time, and initially empty consumption time.
5. Sends a link whose token appears only in the URL fragment: `/register-passkey#token=...`.
6. Returns the generic response without returning the token.

The default grant lifetime is 10 minutes. The raw token is never stored in PostgreSQL or logs. Hashing protects the database if its contents are disclosed, but the token remains a bearer capability: anyone who obtains the email link can attempt enrollment until it expires or is consumed.

Email and database failures use the same generic client response. Stable, non-sensitive server events indicate the failure category without SMTP messages, connection strings, email addresses, or tokens.

## 3. Mailpit local development

Mailpit is a local email catcher. It accepts mail without delivering it to real recipients and provides a browser inbox.

- Image: `axllent/mailpit:v1.34.0`.
- SMTP: `127.0.0.1:1025`.
- Inbox: `http://127.0.0.1:8025`.
- Both ports are published only on loopback.
- SMTP uses no credentials and does not require TLS.
- The mailer factory refuses to run outside `NODE_ENV=development`.
- Configuration rejects non-loopback SMTP hosts.

Mailpit is not a production email service. The current backend intentionally refuses production startup until a separately reviewed production email provider is implemented. Production deployment must also validate sender identity, deliverability, TLS, abuse controls, and link security.

## 4. WebAuthn registration flow

### 4.1 Registration options

`POST /api/auth/passkey/registration/options` accepts exactly `{ "enrollmentToken": "..." }`.

The server hashes the supplied token, loads the grant and its user, and rejects unknown, malformed, expired, consumed, disabled, or deleted cases with `400 INVALID_ENROLLMENT_GRANT`.

For a valid grant, the server:

1. Generates a fresh 32-byte challenge.
2. Generates WebAuthn options with the configured relying-party name and ID.
3. Uses the 16-byte binary representation of the internal user UUID as the stable WebAuthn user handle.
4. Requires a discoverable/resident credential and user verification.
5. Uses `attestationType: "none"` to avoid collecting attestation statements.
6. Excludes the user's existing non-revoked credential IDs.
7. Atomically consumes the grant and creates the challenge in one database transaction.

The conditional SQL claim includes the grant ID, an unconsumed state, a future expiry, and an active/non-deleted user relation. Only one concurrent request can claim the grant. Expiry and consumption time use PostgreSQL's `clock_timestamp()` rather than a request-time application timestamp. The response is:

```json
{
  "ceremonyId": "server-generated-uuid",
  "options": { }
}
```

The default challenge lifetime is 2 minutes. The challenge is bound to one user and one ceremony. Once options have been issued, a failed or abandoned verification requires a new enrollment email because the grant is already consumed.

### 4.2 Browser ceremony

The email link uses `/register-passkey#token=...`. URL fragments are not sent in HTTP requests. The frontend consumes and validates the fragment at module initialization, immediately replaces it with `/#/register`, and then sends the token in a JSON request body. Request logging excludes bodies.

After receiving the options, the page calls `startRegistration({ optionsJSON })` from `@simplewebauthn/browser`. The authenticator creates a new key pair, keeps the private key on the device or synchronized authenticator, and returns a credential ID, public key, signed authenticator data, and client data.

### 4.3 Verification and persistence

`POST /api/auth/passkey/registration/verify` accepts exactly:

```json
{
  "ceremonyId": "server-generated-uuid",
  "response": { }
}
```

The server loads the ceremony and rejects unknown, expired, consumed, disabled, or deleted cases before verification. It then atomically claims the challenge with a conditional SQL update that uses PostgreSQL's clock for both expiry and consumption. Consumption occurs before cryptographic verification so an invalid attempt cannot be retried and concurrent requests cannot both succeed.

SimpleWebAuthn verifies:

- The response type is `webauthn.create`.
- The client challenge exactly matches the stored challenge.
- The origin exactly matches `WEBAUTHN_ORIGIN`.
- The relying-party ID exactly matches `WEBAUTHN_RP_ID`.
- The authenticator data and attestation structure are valid.
- User presence and user verification are present.

Verification metadata is checked again before persistence. Credential ID and `rawId` must match, and unknown transports are rejected rather than silently discarded. In the persistence transaction, the user row is selected with `FOR UPDATE` while eligibility is rechecked, and the credential is inserted before that lock is released. Future disable and soft-delete operations must update the same user row transactionally so they serialize with this check.

Success returns HTTP `201` with `{ "status": "registered" }`. This stores a credential; it does not create a session or sign the user in.

## 5. Credential storage

Verified credentials use the existing `passkey_credentials` model:

- `credentialId`: raw credential ID bytes.
- `publicKey`: COSE public-key bytes.
- `signCounter`: authenticator signature counter as `BigInt`.
- `backupEligible`: true for a multi-device credential.
- `backupState`: the verified backup flag.
- `deviceType`: `SINGLE_DEVICE` or `MULTI_DEVICE`.
- `authenticatorAttachment`: `PLATFORM`, `CROSS_PLATFORM`, or null.
- `transports`: explicitly mapped enum values, including `CABLE` and `SMART_CARD`.
- `aaguid`: 16-byte authenticator model identifier.
- `userId`: the user bound to the consumed ceremony.

Private authenticator keys are generated and retained by the authenticator. The application never receives or stores them. Duplicate credential IDs return `409 CREDENTIAL_ALREADY_REGISTERED`; other persistence failures return a sanitized `503 DATABASE_UNAVAILABLE`.

The new grant and challenge tables use 32-byte length checks, expiry-after-creation checks, and consumption-within-lifetime checks. Both tables also have user, consumption/expiry, and expiry indexes.

## 6. Relying-party configuration

The RP ID is the domain scope allowed for the credential. The origin is the exact web origin permitted to perform the ceremony. They must match: the origin hostname must equal the RP ID.

| Variable | Default | Purpose |
| --- | --- | --- |
| `WEBAUTHN_RP_ID` | `localhost` | Relying-party domain scope. |
| `WEBAUTHN_RP_NAME` | `Passkey Auth Research` | Human-readable RP name. |
| `WEBAUTHN_ORIGIN` | `http://localhost:5173` | Exact allowed frontend origin. |
| `WEBAUTHN_CHALLENGE_TTL_MS` | `120000` | Challenge lifetime; allowed range 30 seconds to 5 minutes. |
| `WEBAUTHN_ENROLLMENT_GRANT_TTL_MS` | `600000` | Grant lifetime; allowed range 1 minute to 30 minutes. |
| `MAILPIT_SMTP_HOST` | `127.0.0.1` | Loopback-only development SMTP host. |
| `MAILPIT_SMTP_PORT` | `1025` | Mailpit SMTP port. |
| `MAILPIT_FROM_EMAIL` | `passkey-research@localhost.test` | Development sender address. |

Origins with paths, queries, fragments, embedded credentials, or non-HTTP(S) schemes are rejected. Production requires HTTPS. Local HTTP is acceptable only for local development. Changing the RP ID or origin changes the credential scope, so development and production values must be chosen deliberately.

## 7. Threat model and security controls

| Threat | Implemented control | Remaining limitation |
| --- | --- | --- |
| Account enumeration through enrollment requests | Identical generic `202` responses for eligible, unknown, disabled, and deleted accounts | Timing differences are not eliminated. |
| Unauthenticated enrollment abuse | Development-only Mailpit, loopback-only SMTP, and a process-local request limit keyed by client address and email | Limits reset on restart and are not shared across instances; per-account grant caps and resend cooldowns remain deferred. |
| Raw enrollment token disclosed by the database | Only a SHA-256 token hash is stored | The emailed raw token is still a bearer capability. |
| Email-link replay | Expiring grant with atomic single-use consumption using the database clock | Email-account compromise can authorize enrollment. |
| Cross-site WebAuthn registration | Exact origin and RP ID verification | Production HTTPS and browser hardening remain operational responsibilities. |
| Challenge guessing or replay | 32 random bytes, user/ceremony binding, short expiry, atomic consumption using the database clock | A disclosed challenge is consumed rather than retried. |
| Concurrent duplicate success | Conditional database claim for grants and challenges | Live database concurrency still requires integration testing after migration approval. |
| Credential substitution | Signature, client data, authenticator data, and RP/origin verification | Real authenticator interoperability is not covered by synthetic fixtures. |
| Credential ID collision | Unique database constraint and sanitized `409` response | None specific to this stage. |
| Sensitive data in errors or logs | Centralized safe errors; route-pattern logging without bodies, tokens, challenges, public keys, or database details | Hosting-platform and reverse-proxy logs need separate review. |
| Disabled or deleted user enrollment | Checks before options and during atomic claim; user-row lock and eligibility recheck in the persistence transaction | Future disable/delete writes must use the same row. |
| Credential removal leaves sessions active | Passkey revocation and TOTP disable revoke the account's other sessions inside the same transaction and record `SESSION_REVOKED` events | The session performing the CSRF-protected change remains signed in by design; recovery-code regeneration does not revoke sessions because it does not change the authenticator. |
| Development email accidentally used in production | Loopback-only configuration and development-only mailer factory | A production provider must be implemented and reviewed separately. |

Additional operational controls are still required: HTTPS termination, HSTS validation, secure secret management, dependency monitoring, backups, log retention, abuse monitoring, and an incident-response process.

## 8. Sessions, passkey sign-in, and TOTP

### 8.1 Sessions

Sign-in issues an opaque session token of 32 random bytes, base64url-encoded. Only its SHA-256 hash is stored in PostgreSQL. The cookie is `HttpOnly`, `SameSite=strict` by default, and `Secure` in production. Sessions expire after 30 minutes of inactivity and 8 hours absolutely; validation refreshes the idle deadline up to the absolute expiry.

Cookie-authenticated state changes require a matching CSRF token (double-submit cookie and header) compared in constant time. Logout revokes the current session. Session-management endpoints list and revoke sessions belonging to the signed-in user only.

Session policy for credential changes:

- Password change revokes every other active session and keeps the current one.
- Passkey revocation revokes every other active session and keeps the current one.
- TOTP disable revokes every other active session and keeps the current one.
- TOTP enrollment and confirmation do not revoke sessions because they add protection.
- Recovery-code regeneration does not revoke sessions because it replaces recovery codes but leaves the password and TOTP secret unchanged.
- Passkey rename does not revoke sessions because it does not change a credential.

Revoked sessions are recorded as `SESSION_REVOKED` security events with a reason code. Other users' sessions are never touched.

### 8.2 Passkey authentication

`POST /api/auth/passkey/login/options` issues a server-generated ceremony with a 32-byte challenge. `POST /api/auth/passkey/login/verify` atomically consumes the challenge before verification, then verifies the response type, challenge, origin, RP ID, user verification, credential eligibility, user handle binding, signature, and counter.

The stored counter is compared and updated atomically. A counter that does not advance for a credential with a non-zero stored counter is recorded as a counter anomaly and rejected. Synchronized passkeys may legitimately report zero or non-monotonic counters; the application follows SimpleWebAuthn's counter semantics rather than treating every repeat as proof of cloning.

### 8.3 Attestation and assurance limits

Enrollment requests `attestationType: "none"`. The server does not collect or validate attestation statements and does not maintain an authenticator allow-list. Therefore it does not prove the authenticator model, provenance, or certification level. It relies on origin/RP binding, user verification, and signature verification.

Signature-counter anomaly detection is best-effort clone detection. It is not proof of compromise, and many synchronized passkey providers do not maintain per-credential counters. Out of scope: attestation trust policy, authenticator metadata services, enterprise device management, and hardware tamper evidence.

### 8.4 TOTP baseline

TOTP secrets use AES-256-GCM with a fresh 12-byte nonce, a 16-byte tag, and externally managed key material. Codes follow RFC 6238 (SHA-1, six digits, 30-second steps) with a ±1 step window and atomic `lastUsedStep` replay prevention. Recovery codes are randomly generated, stored only as peppered HMAC hashes, and consumed atomically. Raw secrets, keys, codes, and recovery codes are never logged.

Password accounts without TOTP sign in with password only. Accounts with TOTP enabled receive a short-lived, single-use, user-bound challenge before a session is created.

## 9. Logging and error policy

API errors contain a stable code, safe message, and request ID. Stack traces, database errors, environment values, SMTP exceptions, and internal exception details are not returned to clients.

Server logs contain only request IDs, methods, route patterns, status codes, durations, and stable error codes. They exclude:

- Request and response bodies.
- Email addresses.
- Enrollment tokens and token hashes.
- Raw challenges.
- Credential IDs and public keys.
- Client data, authenticator data, signatures, and private keys.
- Database credentials and connection strings.

## 10. Beginner-friendly registration walkthrough

1. **An account already exists.** Account creation only records an email address. It does not create a password or authenticate anyone.
2. **The person requests a passkey email.** The registration page sends the email to the enrollment endpoint. The response deliberately does not reveal whether the account exists.
3. **The server creates a temporary capability.** It generates a random enrollment token, stores only its hash, and sends the raw token to Mailpit in a local email link.
4. **The browser opens the link.** The token is hidden in the URL fragment. The frontend reads it, removes it from the visible URL, and sends it to the server in a JSON request.
5. **The server creates a ceremony.** It checks the token, user status, and expiry, then atomically consumes the grant and creates a short-lived user-bound challenge.
6. **The browser asks the authenticator to create a passkey.** Face recognition, a device PIN, or a security key proves user verification. The private key stays on the authenticator.
7. **The server verifies the signed response.** It checks the challenge, origin, RP ID, response type, signature data, and required presence/verification flags. It consumes the challenge first so it cannot be reused.
8. **Only verified public data is stored.** PostgreSQL receives the credential ID, public key, counter, and device metadata. It never receives the private key.
9. **Registration finishes.** A `201 registered` response means the credential was saved. The person can then sign in with that passkey; registration itself does not create a session.

If verification fails or expires, the safe action is to request a new enrollment email. Reusing the old email link or ceremony will fail because each capability is single-use.

## 11. Testing and limitations

The automated tests cover enrollment validation, generic registration and enrollment responses, hash-only token storage, disabled/deleted users, expiry, replay, concurrent consumption, database-clock expiry rechecks, challenge binding, credential exclusion, valid and invalid WebAuthn responses, wrong origins and RP IDs, missing user verification, duplicate credentials, user-row locking before persistence, persistence failures, metadata mapping, passkey assertion verification, counter regression, session creation and revocation, CSRF, password and TOTP flows, rate limiting, and secret-safe errors and logging.

WebAuthn tests generate synthetic P-256 key pairs, COSE public keys, authenticator data, `none` attestation objects, and client data, then call the installed SimpleWebAuthn server verifier. Mocked Prisma operations simulate database behavior. These tests do not claim compatibility with a specific browser, operating system authenticator, synchronized passkey provider, or live database transaction.

Manual Windows Hello (or another platform authenticator) verification of passkey registration and sign-in is still required and has not been claimed as passed. This is a research prototype, not a production authentication service.
