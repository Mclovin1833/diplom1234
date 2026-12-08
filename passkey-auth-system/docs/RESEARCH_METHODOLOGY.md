# Research Methodology

This document describes how the Research Dashboard records and summarizes
authentication attempts. It is a research prototype: the dashboard reports
descriptive measurements from real sign-ins and makes no claim of statistical
significance.

## Scope

Three sign-in methods are compared:

- `PASSWORD`: email and password only.
- `PASSWORD_TOTP`: email, password, and a TOTP or recovery code.
- `PASSKEY`: WebAuthn passkey authentication.

Only attempts that occur while an experiment is active are recorded. No
passwords, password hashes, TOTP secrets or codes, recovery codes, passkey
public keys, signatures, challenges, session tokens, CSRF tokens, or cookies
are stored or transmitted with a research attempt.

## Experiment lifecycle

1. The researcher creates a named experiment and selects one method.
2. The active experiment is stored locally in the browser (`localStorage`)
   together with its method and activation time.
3. Sign-in flows check the active experiment. A timer starts only when the
   active experiment method matches the flow being used.
4. When the flow reaches a final result, a single attempt record is created.
5. Completed records wait in a metadata-only local queue until an
   authenticated session is available, then they are submitted. Successful
   submissions are removed from the queue. Records rejected as invalid,
   forbidden, or missing are discarded; authentication, network, and server
   failures keep the record for a later retry.

An attempt that never reaches a final result is not recorded and is not
counted in metrics.

## Timing

Timing uses the browser's monotonic clock (`performance.now()`) for the
duration and ISO 8601 wall-clock timestamps for the start and completion.

- `PASSWORD`: starts when the password form is submitted and ends when the
  server returns a final sign-in result.
- `PASSWORD_TOTP`: starts at the initial password submission and ends after
  the TOTP or recovery-code verification returns a final result. A retryable
  incorrect code ends the attempt as `FAILURE` / `INVALID_TOTP`; a new code
  submission starts a new attempt.
- `PASSKEY`: starts when passkey sign-in is initiated and ends when the
  credential and resulting session are verified.

Recorded durations are clamped to 0 through 30 minutes. The server also
validates that the duration is consistent with the submitted timestamps and
that timestamps are close to the request time.

## Outcomes

Each attempt has exactly one outcome:

- `SUCCESS`: the method completed and a session was established.
- `FAILURE`: the method completed but the credential or code was rejected.
- `CANCELLED`: the user cancelled the flow (for example, dismissed a passkey
  prompt or left the TOTP step).
- `EXPIRED`: the challenge or enrollment window expired.
- `ERROR`: the flow could not complete for an environmental reason.

Safe error categories are `INVALID_CREDENTIALS`, `INVALID_TOTP`,
`INVALID_PASSKEY`, `RATE_LIMITED`, `USER_CANCELLED`, `EXPIRED_CHALLENGE`,
`NETWORK_ERROR`, `SERVER_ERROR`, and `OTHER`. Categories are validated
against the outcome; for example, `SUCCESS` has no category.

## Metrics

For each method, the dashboard reports:

- total attempts, successes, failures, cancellations, expirations, and errors;
- success and failure rates, which are empty when the method has no attempts;
- average, median, minimum, and maximum duration in milliseconds;
- error-category counts;
- attempts over time, grouped by UTC calendar day.

Empty datasets render explicit empty states rather than zero-valued
conclusions.

## Filters and export

Summary, attempt list, and CSV export share the same filters: method,
experiment, and an inclusive UTC date range. Results are always limited to the
signed-in user's own experiments and attempts.

CSV export contains only the experiment ID and name, authentication method,
attempt timestamp in `en-US` UTC format, duration in milliseconds, outcome,
and error category. Values are quoted and escaped, and leading formula
characters are neutralized.

## Localization

All dates, times, calendars, and exported timestamps use `en-US` formatting
in UTC and do not depend on the operating-system or browser locale. The
From and To filters use an explicit English calendar picker.
