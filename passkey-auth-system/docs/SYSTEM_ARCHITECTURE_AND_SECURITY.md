# Passkey Auth Research — System Architecture and Security

**Document type:** Read-only architecture and security investigation  
**Repository:** `passkey-auth-system` (workspace root)  
**Repository snapshot:** commit `ba16ca4` (`Add research dashboard and complete English localization`)  
**Document date:** 2026-12-06  
**Scope:** Source code, Prisma schema, migrations, tests, documentation, and configuration files present in the repository at the time of inspection.

> **Important scope statement**
>
> This document was produced by inspecting the repository. It does **not** report a new test run, a new database run, a new browser session, or a new authenticator ceremony. Existing automated tests were read and counted, but were not executed during this documentation pass. Existing project documents were read, but their historical results were not independently reproduced.
>
> No application source code, frontend component, backend handler, Prisma schema, migration, database record, environment variable, or configuration file was modified to produce this document. The only file created by this task is this document.

---

## Evidence convention

Every substantive status in this document uses one or more of the following labels.

| Label | Meaning |
|---|---|
| **S** | Implemented in source and confirmed by source inspection during this pass. |
| **T** | Automated test cases covering the area are present in the reviewed test files. They were **not executed** in this pass, so this is not a claim that they currently pass. |
| **M** | Manually verified by a person. No new manual verification was performed for this document, so **M is not claimed anywhere in this document**. |
| **L** | Verified against a real browser, real authenticator, and/or live PostgreSQL database. **L is not claimed anywhere in this document**. |
| **N** | Not implemented in the reviewed source. |
| **U** | Unknown, not verified, or only asserted by older project documentation that conflicts with the current source. |

A label describes evidence, not confidence in the design. For example, “S” means the behavior is visible in the source; it does not mean the behavior has been proven secure or has been exercised against a real database.

**No secrets are included in this document.** Environment variable names and configuration limits are described, but values from `.env` are not reproduced. No password, session token, enrollment token, CSRF token, TOTP secret, recovery code, encryption key, recovery pepper, private key, or database password appears in this document.

---

## Table of contents

1. [System Overview](#1-system-overview)
2. [Technology Stack](#2-technology-stack)
3. [Complete Project Structure](#3-complete-project-structure)
4. [System Architecture](#4-system-architecture)
5. [Frontend Architecture](#5-frontend-architecture)
6. [Backend Architecture](#6-backend-architecture)
7. [Database Architecture](#7-database-architecture)
8. [Authentication Flows](#8-authentication-flows)
9. [Session Management](#9-session-management)
10. [Security Architecture and Control Matrix](#10-security-architecture-and-control-matrix)
11. [Threat Model](#11-threat-model)
12. [Error Handling and Logging](#12-error-handling-and-logging)
13. [Testing and Verification](#13-testing-and-verification)
14. [Deployment and Configuration](#14-deployment-and-configuration)
15. [Implemented vs Missing Features](#15-implemented-vs-missing-features)
16. [Complete Data Flows](#16-complete-data-flows)
17. [Security Assessment](#17-security-assessment)
18. [Glossary](#18-glossary)

---

## 1. System Overview

### 1.1 Purpose

This repository is an **academic research prototype** for comparing authentication experiences:

- password-only authentication,
- password plus a time-based one-time password (TOTP) second factor,
- passkey (WebAuthn) authentication.

It also contains a research dashboard that records client-reported authentication attempts and produces comparison metrics and CSV exports.

The system is designed to demonstrate and study authentication flows. It is **not** presented by the reviewed source or by this document as a production identity provider.

### 1.2 Runtime shape

At a high level, the running development system consists of:

- a React single-page application served by Vite,
- a Node.js/Express JSON API,
- a PostgreSQL database accessed through Prisma,
- a local Mailpit SMTP server used only for development passkey enrollment emails,
- the browser’s WebAuthn implementation and platform authenticator for passkeys.

The API listens on loopback `127.0.0.1:3000`. Vite serves the SPA in development and proxies `/api` to the API. PostgreSQL is published on loopback port `5433`. Mailpit is published on loopback ports `8025` (web UI) and `1025` (SMTP).

### 1.3 Authentication methods and status

| Authentication path | What exists in source | Evidence | Important qualification |
|---|---|---|---|
| Password-only | Registration, login, Argon2id password hashing, session issuance, password change. | **S/T** | Passwords are not email-verified. There is no password reset. No live database or browser verification was performed in this pass. |
| Password + TOTP | Password login can return a TOTP challenge; TOTP enrollment, confirmation, login verification, recovery codes, regeneration, and disable are implemented. | **S/T** | TOTP is available only for accounts that have a password. A passkey login does not ask for TOTP. No real authenticator was used in this pass. |
| Passkey / WebAuthn | Account creation by email, enrollment link, registration options and verification, login options and verification, credential listing, rename, revoke, counter checks. | **S/T** | Enrollment email delivery exists only through the development Mailpit mailer. No real authenticator or live browser ceremony was performed in this pass. |
| Logout | Revokes the current session and clears cookies; returns `204` even when no valid session exists. | **S/T** | CSRF is checked only when a valid session is present. |
| Session management | List active sessions, revoke one, revoke all others. | **S/T** | Session state is stored in PostgreSQL; rate limiting is process-local. |
| Account security operations | Change password, rename/revoke passkeys, enable/disable TOTP, regenerate recovery codes. | **S/T** | There is no account deletion, account disable endpoint, email change, or password reset. |
| Research dashboard | Experiment creation, client-reported attempt recording, summaries, attempt listing, CSV export. | **S/T** | Attempt data is client-reported. The server does not cryptographically link an attempt to an actual authentication event. |

### 1.4 Relationship between authentication paths

The three authentication methods are not three interchangeable factors on one account in every combination:

- A **password account** has an Argon2id password hash. It may optionally enable TOTP.
- A **password + TOTP account** is a password account whose TOTP credential is enabled. Password login then requires either a current TOTP code or a recovery code.
- A **passkey account** is an account authenticated through WebAuthn. A passkey login completes with the authenticator assertion and does not request a TOTP code.
- An account can have a password and one or more passkeys. In that case the user can choose either login path. Enabling TOTP affects the password path; it does not add a TOTP prompt to the passkey path.
- The source constrains TOTP enrollment to accounts that already have a password. The Settings UI states that passkey-only accounts cannot use TOTP.

### 1.5 Core capabilities present in source

- Exact-property request-body validation for many handlers.
- Email normalization and syntax validation before database writes.
- Custom session tokens hashed with SHA-256 before storage.
- HttpOnly session cookie, SameSite policy, Secure flag in production configuration.
- Double-submit CSRF protection for authenticated mutations.
- Argon2id password hashing with a dummy hash for unknown-account login attempts.
- TOTP secret generation, AES-256-GCM encryption at rest, replay protection through `lastUsedStep`, and HMAC-protected single-use recovery codes.
- WebAuthn registration and authentication using `@simplewebauthn/server`.
- Single-use enrollment grants and single-use WebAuthn challenges with conditional database claims.
- Credential ownership checks and a last-active-passkey guard.
- Security headers on API responses, request IDs, safe request logging, and security-event records.
- Process-local request rate limiting and a separate in-memory password/TOTP failure limiter.
- Research attempt validation, idempotency by client attempt ID, metrics, filters, and CSV formula-injection defense.
- English-only UI with local validation messages and a dark/light theme.

### 1.6 Explicit non-goals and non-capabilities

The reviewed source does **not** contain:

- email ownership verification,
- password reset,
- email address change,
- account deletion or account disable API,
- administrative user management,
- production email delivery,
- production static file serving by Express,
- TLS termination or a reverse-proxy configuration,
- distributed rate limiting or a shared cache,
- session cleanup jobs or key rotation jobs,
- monitoring, alerting, backups, or restore procedures,
- WebAuthn attestation trust policy,
- a passkey recovery path that does not depend on the development mailer,
- server-verified linkage between research attempts and real authentication events.

### 1.7 Overall status

For the reviewed snapshot, the authentication mechanics are substantially implemented in source and have a meaningful automated test suite defined. The system is nevertheless a **research prototype**:

- some tests use a stateful mocked Prisma client, not live PostgreSQL;
- WebAuthn tests use synthetic keys and authenticator data, not a real authenticator;
- the production startup path is intentionally blocked by the development-only mailer;
- several security and operational controls that a production service would require are absent.

These limitations are examined in Chapters 13, 15, and 17.

---

## 2. Technology Stack

### 2.1 Backend

| Technology | Version or constraint | Role |
|---|---|---|
| Node.js | 24.x in the inspected environment | Runtime for the API and tests. |
| ECMAScript modules | `"type": "module"` | Server code uses ESM imports. |
| Express | `^5.3.0` | HTTP API framework. |
| Prisma Client | `7.10.1` | Database access and generated client. |
| `@prisma/adapter-pg` | `7.10.1` | PostgreSQL driver adapter for Prisma. |
| `pg` | `8.23.1` | PostgreSQL driver. |
| PostgreSQL | 18 (Docker image) | Persistent relational database. |
| `argon2` | `0.45.2` | Argon2id password hashing. |
| `@simplewebauthn/server` | `14.1.0` | WebAuthn registration and authentication verification. |
| `nodemailer` | `10.6.1` | Development SMTP delivery to Mailpit. |
| `qrcode` | `1.5.4` | Server-side QR data URL generation for TOTP provisioning. |
| `dotenv` | `18.0.10` | Loading environment variables. |
| `tsx` | `4.23.15` | Running the TypeScript database check script. |

The Express dependency is declared with a caret range while Prisma and the WebAuthn server package are pinned exactly. The installed versions are those resolved in the repository at inspection time; this document does not claim a fresh dependency audit.

### 2.2 Frontend

| Technology | Version or constraint | Role |
|---|---|---|
| React | `^19.3.1` | UI rendering. |
| React DOM | `^19.3.1` | Browser rendering. |
| `@simplewebauthn/browser` | `14.0.0` | Browser WebAuthn calls. |
| Vite | `^8.4.0` | Development server and production bundler. |
| `@vitejs/plugin-react` | `^6.3.0` | React support in Vite. |
| TypeScript | `^7.0.2` | Static typing for the frontend and type checking. |
| React types | React 19 type packages | Type definitions. |

The frontend does **not** use React Router, Redux, a query library, or a component framework. Routing is a custom hash router in `src/App.tsx`; server state is loaded through small typed API modules; theme state uses `useSyncExternalStore`.

### 2.3 Database and development infrastructure

| Component | Image/configuration | Role |
|---|---|---|
| PostgreSQL | PostgreSQL 18 Alpine container | Application database. Published on `127.0.0.1:5433`. |
| Mailpit | `axllent/mailpit:v1.34.0` | Development-only SMTP capture and web UI. SMTP on `127.0.0.1:1025`, UI on `127.0.0.1:8025`. |
| Vite dev server | `vite --host 0.0.0.0` | SPA development server, default port 5173, `/api` proxied to `127.0.0.1:3000`. |
| Express API | Hardcoded `127.0.0.1:3000` in `server/index.js` | JSON API. |

There is no Redis, message queue, job worker, reverse proxy, or container definition for the Node API in the reviewed repository.

### 2.4 Test and quality tooling

| Tool | Role |
|---|---|
| `node:test` | Test runner. The `test` script is `node --test tests`. |
| Node assertions | Assertions inside the test files. |
| TypeScript compiler | `tsc -b` for type checking and as the first build step. |
| Vite build | Frontend bundling after type checking. |

`package.json` scripts:

| Script | Command | Purpose |
|---|---|---|
| `dev` | `vite --host 0.0.0.0` | Start the frontend development server. |
| `dev:server` | `node --watch server/index.js` | Start the API with Node watch mode. |
| `build` | `tsc -b && vite build` | Type-check and build the frontend. |
| `preview` | `vite preview --host 0.0.0.0` | Preview the built frontend. |
| `test` | `node --test tests` | Run the test suite. |
| `typecheck` | `tsc -b --pretty false` | Type-check without emitting. |
| `db:generate` | `prisma generate` | Generate the Prisma client. |
| `db:migrate` | `prisma migrate dev` | Create or apply development migrations. |
| `db:deploy` | `prisma migrate deploy` | Apply committed migrations. |
| `db:status` | `prisma migrate status` | Check migration state. |
| `db:check` | `tsx --env-file=.env server/db/check-connection.js` | Read-only database connectivity and table check. |

### 2.5 Security-relevant dependency roles

- `argon2` supplies the password KDF. The application uses Argon2id, not Argon2i or Argon2d.
- `@simplewebauthn/server` verifies WebAuthn responses. The application configures expected origin, RP ID, challenge, and user-verification requirements.
- `nodemailer` is used only by the development mailer. The application deliberately refuses to construct that mailer outside development.
- `qrcode` converts the `otpauth://` provisioning URI into a QR data URL. The TOTP secret itself is generated by the application with Node’s cryptographic random generator.
- Prisma and `pg` are the only database access path in application source. Raw SQL is used through Prisma tagged templates for specific atomic claims and row locks.

---

## 3. Complete Project Structure

### 3.1 Repository tree

The tree below excludes `.git/`, `node_modules/`, `dist/`, and `server/generated/prisma/` contents to keep the structure readable. The excluded directories exist but are not hand-authored application source. Archive files (`*.zip`) are workspace artifacts, not runtime inputs.

```text
passkey-auth-system/
├── .env                         # local environment values; not reproduced here
├── .env.example                 # documented environment template
├── .gitignore
├── check-grants.mjs             # read-only diagnostic for enrollment grants
├── test-mailpit.mjs             # standalone SMTP diagnostic
├── docker-compose.yml           # PostgreSQL and Mailpit
├── index.html                   # Vite HTML entry point
├── package.json
├── package-lock.json
├── prisma.config.ts
├── tsconfig.json
├── tsconfig.app.json
├── tsconfig.node.json
├── vite.config.ts
├── dist.zip                     # workspace archive, not runtime source
├── docs.zip                     # workspace archive, not runtime source
├── node_modules.zip             # workspace archive, not runtime source
├── prisma.zip                   # workspace archive, not runtime source
├── server.zip                   # workspace archive, not runtime source
├── src.zip                      # workspace archive, not runtime source
├── docs/
│   ├── RESEARCH_METHODOLOGY.md
│   ├── SECURITY_DESIGN.md
│   ├── SECURITY_EVALUATION.md
│   ├── SECURITY_REMEDIATION.md
│   └── SYSTEM_ARCHITECTURE_AND_SECURITY.md   # this document
├── prisma/
│   ├── schema.prisma
│   └── migrations/
│       ├── migration_lock.toml
│       ├── 20261129104653_init/migration.sql
│       ├── 20261129133822_passkey_enrollment/migration.sql
│       ├── 20261130191330_add_passkey_authentication_challenges/migration.sql
│       ├── 20261203120000_add_missing_passkey_authentication_challenges/migration.sql
│       ├── 20261203170000_add_password_totp_two_factor/migration.sql
│       └── 20261203190000_add_research_dashboard/migration.sql
├── server/
│   ├── app.js
│   ├── index.js
│   ├── auth/
│   │   ├── audit.js
│   │   ├── credentials.js
│   │   ├── csrf.js
│   │   ├── development-mailer.js
│   │   ├── passkey-authentication.js
│   │   ├── passkey-registration.js
│   │   ├── password-hash.js
│   │   ├── password.js
│   │   ├── rate-limit.js
│   │   ├── registration.js
│   │   ├── research.js
│   │   ├── security-events.js
│   │   ├── session-management.js
│   │   ├── session.js
│   │   └── totp.js
│   ├── db/
│   │   ├── check-connection.js
│   │   └── client.js
│   ├── research/
│   │   ├── csv.js
│   │   └── metrics.js
│   ├── security/
│   │   ├── config.js
│   │   ├── cookies.js
│   │   ├── errors.js
│   │   ├── middleware.js
│   │   ├── request-rate-limit.js
│   │   ├── session-middleware.js
│   │   ├── totp-crypto.js
│   │   └── validation.js
│   └── generated/prisma/        # generated client; excluded from Git
├── src/
│   ├── App.tsx
│   ├── main.tsx
│   ├── navigation.ts
│   ├── routes.ts
│   ├── theme.ts
│   ├── vite-env.d.ts
│   ├── api/
│   │   ├── account.ts
│   │   ├── client.ts
│   │   ├── credentials.ts
│   │   ├── health.ts
│   │   ├── passkeys.ts
│   │   ├── password.ts
│   │   ├── research.ts
│   │   ├── security-events.ts
│   │   ├── session.ts
│   │   └── totp.ts
│   ├── assets/fonts/
│   │   ├── ibm-plex-mono-400-latin.woff2
│   │   ├── ibm-plex-mono-500-latin.woff2
│   │   └── manrope-latin.woff2
│   ├── components/
│   │   ├── AnimatedNumber.tsx
│   │   ├── AppShell.tsx
│   │   ├── Badge.tsx
│   │   ├── Button.tsx
│   │   ├── Card.tsx
│   │   ├── DateField.tsx
│   │   ├── Icon.tsx
│   │   ├── Notice.tsx
│   │   ├── PageHeader.tsx
│   │   ├── PasswordField.tsx
│   │   ├── PasswordSecurityPanel.tsx
│   │   ├── ResearchCharts.tsx
│   │   ├── Reveal.tsx
│   │   ├── TextField.tsx
│   │   ├── ThemeToggle.tsx
│   │   └── TotpSecurityPanel.tsx
│   ├── hooks/
│   │   ├── useCurrentAccount.ts
│   │   ├── useInView.ts
│   │   └── useTheme.ts
│   ├── lib/english-validation.ts
│   ├── pages/
│   │   ├── CredentialsPage.tsx
│   │   ├── DashboardPage.tsx
│   │   ├── LoginPage.tsx
│   │   ├── RegisterPage.tsx
│   │   ├── ResearchDashboardPage.tsx
│   │   ├── SecurityEventsPage.tsx
│   │   ├── SessionsPage.tsx
│   │   └── SettingsPage.tsx
│   ├── research/tracker.ts
│   └── styles/
│       ├── global.css
│       ├── research.css
│       └── tokens.css
└── tests/
    ├── auth-me.test.js
    ├── credentials.test.js
    ├── localization.test.js
    ├── passkey-authentication.test.js
    ├── passkey-configuration.test.js
    ├── passkey-enrollment.test.js
    ├── passkey-registration-verification.test.js
    ├── password-auth.test.js
    ├── rate-limit.test.js
    ├── registration.test.js
    ├── research.test.js
    ├── security-events.test.js
    ├── security-foundation.test.js
    ├── session-management.test.js
    ├── totp-auth.test.js
    ├── totp-crypto.test.js
    └── helpers/
        ├── passkey-app.js
        └── webauthn-fixture.js
```

### 3.2 Directory responsibilities

| Path | Responsibility |
|---|---|
| `server/app.js` | Express app construction, middleware order, route table, rate-limiter key functions, handler wiring. |
| `server/index.js` | Process entry point: load config, construct development mailer, construct app, listen on loopback. |
| `server/auth/` | Authentication, credential, session, CSRF, audit, TOTP, passkey, and research handlers. |
| `server/security/` | Configuration validation, cookie parsing, error types, middleware, request rate limiting, session middleware, TOTP cryptography, input validation. |
| `server/research/` | Research metrics and CSV serialization. |
| `server/db/` | Prisma client construction and the read-only connection/table check. |
| `prisma/schema.prisma` | Data model, enums, indexes, and relation definitions. |
| `prisma/migrations/` | Committed, create-only migration history. |
| `src/api/` | Typed fetch wrappers and response parsers. |
| `src/pages/` | Eight route-level pages. |
| `src/components/` | Layout, form, feedback, chart, and security-panel components. |
| `src/research/tracker.ts` | Browser-side experiment and attempt timing state in `localStorage`. |
| `tests/` | Node test files and test helpers. |

### 3.3 Notable repository observations

- There is **no README** in the repository root.
- `server/generated/prisma/` contains the generated Prisma client and is excluded by `.gitignore`. It is a build artifact, not hand-authored source.
- `dist/` contains a build output. The Express process does not serve `dist/`; it exposes only API routes.
- The archive files in the root (`dist.zip`, `docs.zip`, `node_modules.zip`, `prisma.zip`, `server.zip`, `src.zip`) are workspace artifacts. They are not referenced by the application or test scripts inspected.
- `check-grants.mjs` and `test-mailpit.mjs` are operational diagnostics, not part of the application route surface.
- The `.env` file exists locally; its values are intentionally omitted from this document. `.env.example` was inspected for supported variable names.

---

## 4. System Architecture

### 4.1 System context

The user interacts with a browser SPA. The SPA talks to the Express API. The API uses PostgreSQL for durable state and Mailpit for development enrollment email. Passkey ceremonies use the browser’s WebAuthn API and the platform authenticator; the API never receives a private key or raw biometric data.

```mermaid
flowchart LR
    U[Researcher or participant] -->|HTTP on localhost in this repository| SPA[React SPA]
    SPA -->|JSON over /api| API[Express API]
    API -->|Prisma over PostgreSQL protocol| DB[(PostgreSQL 18)]
    API -->|SMTP in development only| MP[(Mailpit)]
    U -->|WebAuthn ceremony| AUTH[Platform authenticator]
    AUTH -->|Registration or assertion response| SPA
    SPA -->|Registration or assertion response| API
```

**Evidence:** S. The diagram reflects `vite.config.ts`, `server/index.js`, `docker-compose.yml`, and the WebAuthn handlers. It does not imply TLS or a production deployment.

### 4.2 Container and runtime architecture

```mermaid
flowchart TB
    subgraph Browser [Browser]
        UI["React SPA<br/>hash routing"]
        WA["WebAuthn browser API"]
        LS["localStorage<br/>theme and research timing"]
    end

    subgraph Node [Node.js processes]
        VITE["Vite dev server<br/>0.0.0.0:5173"]
        EXPRESS["Express API<br/>127.0.0.1:3000"]
        PRISMA["Prisma Client<br/>@prisma/adapter-pg"]
        MAILER["Development mailer<br/>nodemailer"]
    end

    subgraph Docker [Loopback Docker services]
        PG["PostgreSQL 18<br/>127.0.0.1:5433"]
        MAILPIT["Mailpit<br/>SMTP 1025 / UI 8025"]
    end

    UI --> WA
    UI --> LS
    UI -->|API proxy| VITE
    VITE -->|HTTP to API port 3000| EXPRESS
    EXPRESS --> PRISMA
    PRISMA --> PG
    EXPRESS --> MAILER
    MAILER --> MAILPIT
```

**Evidence:** S. Vite is configured with a development proxy for `/api`. The API bind address and port are hardcoded in `server/index.js`. The mailer is constructed only when `config.isDevelopment` is true.

### 4.3 Backend component architecture

```mermaid
flowchart TB
    APP["server/app.js<br/>route table and middleware"]
    CFG["security/config.js<br/>validated frozen config"]
    MW["security/middleware.js<br/>request ID, headers, logging"]
    JSON["express.json<br/>size and content-type checks"]
    SESS["security/session-middleware.js<br/>requireSession"]
    CSRF["auth/csrf.js<br/>double-submit validation"]

    subgraph AuthHandlers [Authentication handlers]
        REG["auth/registration.js"]
        PWD["auth/password.js"]
        TOTP["auth/totp.js"]
        PKREG["auth/passkey-registration.js"]
        PKAUTH["auth/passkey-authentication.js"]
        SESSM["auth/session-management.js"]
        CRED["auth/credentials.js"]
        EVT["auth/security-events.js"]
    end

    subgraph Support [Support modules]
        HASH["auth/password-hash.js"]
        SESSION["auth/session.js"]
        RL["security/request-rate-limit.js"]
        FRL["auth/rate-limit.js"]
        AUDIT["auth/audit.js"]
        CRYPTO["security/totp-crypto.js"]
        RESEARCH["auth/research.js"]
        METRICS["research/metrics.js"]
        CSV["research/csv.js"]
    end

    DB["Prisma Client"]
    PG[(PostgreSQL)]

    APP --> CFG
    APP --> MW
    APP --> JSON
    APP --> SESS
    APP --> CSRF
    APP --> AuthHandlers
    APP --> RESEARCH
    AuthHandlers --> Support
    PWD --> HASH
    TOTP --> CRYPTO
    PWD --> SESSION
    PKREG --> SESSION
    PKAUTH --> SESSION
    TOTP --> SESSION
    SESSM --> SESSION
    RESEARCH --> METRICS
    RESEARCH --> CSV
    AuthHandlers --> AUDIT
    RESEARCH --> DB
    AuthHandlers --> DB
    DB --> PG
```

**Evidence:** S. The diagram shows module dependencies visible in imports; it does not imply that every handler uses every support module.

### 4.4 Request lifecycle and trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted [Untrusted input]
        REQ["HTTP request<br/>headers, cookies, JSON"]
    end

    subgraph API [Express API trust boundary]
        RID["Request ID and safe logger"]
        HDR["Security headers"]
        CT["JSON content-type check"]
        BODY["JSON body parser<br/>configured limit"]
        AUTHN{"Session required?"}
        SESSV["Validate session<br/>hash, expiry, active user"]
        CSRFV{"Mutation CSRF?"}
        HANDLER["Route handler"]
        ERR["Error mapping<br/>safe envelope"]
    end

    subgraph Data [Durable state]
        PG[(PostgreSQL)]
    end

    REQ --> RID --> HDR --> CT --> BODY --> AUTHN
    AUTHN -->|No| HANDLER
    AUTHN -->|Yes| SESSV --> CSRFV
    CSRFV -->|Valid or not required| HANDLER
    CSRFV -->|Invalid| ERR
    HANDLER --> PG
    HANDLER --> ERR
```

**Evidence:** S. This is the middleware order in `server/app.js` for the API surface. Authentication and CSRF are route-specific: some routes are public, some require a session, and only selected authenticated mutations require CSRF.

### 4.5 Architectural characteristics

- **Monolithic API:** one Express process contains all route domains.
- **Server-rendered JSON only:** Express does not render HTML or serve the SPA bundle.
- **Database-backed sessions:** session state is not stored in memory; only rate-limit counters are process-local.
- **Stateless WebAuthn challenges:** challenge records are persisted in PostgreSQL with expiry and consumption timestamps.
- **Development-specific email:** the only mailer implementation is Mailpit-oriented and refuses non-development configuration.
- **No shared infrastructure services:** no Redis, queue, object store, or external identity provider.
- **Same-origin development model:** the browser sees Vite’s origin; Vite proxies `/api` to Express. The API has no CORS middleware.
- **Loopback binding:** the API and Docker services are bound to loopback addresses. Vite is started with `--host 0.0.0.0`, so the development UI may be reachable from the local network even though the API itself binds loopback.

### 4.6 Trust boundaries

| Boundary | What crosses it | Controls in source | Residual concern |
|---|---|---|---|
| Browser to API | Cookies, JSON bodies, WebAuthn responses | JSON content-type requirement, body limit, validation, session cookie, CSRF for mutations, origin/RP verification inside WebAuthn | No CORS configuration; deployment origin assumptions are development-specific. |
| API to PostgreSQL | SQL and parameterized values | Prisma, tagged-template raw SQL, constraints | Database transport security and credentials are deployment concerns, not configured for production. |
| API to SMTP | Enrollment email and URL | Development-only mailer, loopback SMTP host validation | Production delivery is absent; Mailpit is not a production mail server. |
| Browser to authenticator | WebAuthn options and assertions | Browser-mediated origin binding, user verification requirement | No live authenticator verification was performed in this pass. |
| Researcher to research data | Client-recorded attempt fields | Authentication, ownership checks, idempotency, schema validation | The server cannot prove the attempt corresponds to a real authentication event. |

---

## 5. Frontend Architecture

### 5.1 Application shell and routing

The frontend is a React single-page application built with Vite. It does not use React Router. `src/App.tsx` implements a hash router:

- `routeFromHash(window.location.hash)` maps the fragment to one of eight routes.
- `navigateTo` changes the hash and uses the View Transition API when the browser supports it and the user has not requested reduced motion.
- A `hashchange` listener keeps the rendered route synchronized with the URL.
- The document title is updated from the route metadata.
- The selected page is rendered inside `AppShell`.

**Evidence:** S. `src/App.tsx` checks `prefers-reduced-motion: reduce` before using `startViewTransition`.

### 5.2 Routes

| Route | Page | Access behavior |
|---|---|---|
| `#/login` | `LoginPage` | Public. This is the default route when no recognized hash is present. |
| `#/register` | `RegisterPage` | Public. |
| `#/dashboard` | `DashboardPage` | Public preview or authenticated overview, depending on session state. |
| `#/sessions` | `SessionsPage` | Authenticated; redirects or falls back on unauthorized responses. |
| `#/credentials` | `CredentialsPage` | Authenticated; lists active and revoked passkeys. |
| `#/security-events` | `SecurityEventsPage` | Authenticated; paginated and filterable. |
| `#/settings` | `SettingsPage` | Authenticated; appearance and security settings. |
| `#/research` | `ResearchDashboardPage` | Authenticated research area. |

The passkey enrollment link generated by the backend uses the path `/register-passkey#token=...`, not a normal hash route. The SPA reads the fragment token, removes it from the visible URL, and proceeds with passkey registration. A static production host would need to serve the SPA for that path; the reviewed repository does not include such a host configuration.

**Evidence:** S. The route table is in `src/routes.ts`; enrollment-link handling is in `src/pages/RegisterPage.tsx`.

### 5.3 Page responsibilities

| Page | Main responsibilities | Security-relevant behavior |
|---|---|---|
| `LoginPage` | Offers passkey, password, and password + TOTP paths; handles TOTP/recovery step; records research timers. | Does not display server secrets. Rechecks `/api/auth/me` after a passkey login. Shows generic login errors. |
| `RegisterPage` | Password, password + TOTP, and passkey account creation; enrollment-link flow; Mailpit callout. | Does not automatically sign in after registration. Removes the enrollment token from the visible URL. |
| `DashboardPage` | Public preview or authenticated overview; account posture, current session, recent events, TOTP status. | Loads security panels only in the authenticated view. |
| `SessionsPage` | Lists active sessions, marks the current session, revokes one or all others, signs out. | Redirects on unauthorized responses. |
| `CredentialsPage` | Lists passkeys, renames them, revokes them with confirmation. | Disables revoke when the UI believes it is the last active credential. |
| `SecurityEventsPage` | Filters by event type and date range, displays paginated events and reason codes. | Uses UTC day boundaries for the date filter. |
| `SettingsPage` | Theme selection, password change panel, TOTP panel, read-only account identity fields. | Requires authentication. |
| `ResearchDashboardPage` | Creates and selects experiments, tracks pending attempts, displays metrics/charts, lists attempts, exports CSV. | Shows an unauthorized state on 401; research data is user-scoped. |

**Evidence:** S for page structure and calls. UI behavior was not exercised in a browser during this pass.

### 5.4 API client layer

`src/api/client.ts` provides the shared fetch behavior:

- `requestJson` uses `credentials: 'same-origin'` and `cache: 'no-store'`.
- JSON requests send `Content-Type: application/json`.
- Error responses are parsed as `{ error: { code, message } }` and surfaced as an `ApiError` with status and code.
- `204 No Content` returns `null`.
- `mutateWithCsrf` first obtains a CSRF token from `GET /api/auth/csrf`, validates that it is a 43-character token, and sends it in `X-CSRF-Token`.

Typed modules wrap the endpoints:

| Module | Area |
|---|---|
| `src/api/session.ts` | Session parsing, list, revoke one, revoke others, logout. |
| `src/api/account.ts` | Current account and authentication state. |
| `src/api/credentials.ts` | Passkey list, rename, revoke. |
| `src/api/passkeys.ts` | Enrollment link, registration options/verify, authentication options/verify. |
| `src/api/password.ts` | Password registration, password login, password change. |
| `src/api/totp.ts` | TOTP status, enrollment, confirmation, disable, recovery-code regeneration, login verification. |
| `src/api/security-events.ts` | Event type union, labels, paginated event list. |
| `src/api/research.ts` | Experiment and attempt types, parsers, summary, listing, CSV download. |
| `src/api/health.ts` | Backend health status pill. |

**Evidence:** S. The frontend uses runtime parsers for many responses rather than trusting shapes blindly.

### 5.5 Authentication-state handling

`useCurrentAccount` exposes four states: loading, authenticated, public, and error. It loads `/api/auth/me`, treats `401` as public, and reloads on mount and hash changes. `AppShell` disables account loading on public routes. Protected pages handle `401` by redirecting or entering an unauthorized state.

The “public” state is a frontend interpretation. It is not a server-side authorization decision. The server independently enforces sessions on protected routes.

**Evidence:** S.

### 5.6 Research tracking in the browser

`src/research/tracker.ts` stores research state in `localStorage`:

- active experiment key: `passkey.research.active-experiment.v1`,
- pending attempts key: `passkey.research.pending-attempts.v1`.

The active experiment contains an experiment ID, name, authentication method, and start timestamp. Attempt timers use `performance.now()`. The tracker:

- allows password timing for `PASSWORD` and `PASSWORD_TOTP`,
- allows TOTP timing only for `PASSWORD_TOTP`,
- allows passkey timing only for `PASSKEY`,
- caps a recorded attempt at 30 minutes,
- keeps at most 200 pending attempts,
- assigns a UUID `clientAttemptId` for idempotency,
- flushes pending attempts sequentially, stops on unexpected errors, and drops attempts on 400/403/404.

The server validates the payload, timestamps, method, outcome, category, and experiment ownership. It does **not** verify that the recorded attempt corresponds to a real authentication event. The browser is the source of the measurement.

**Evidence:** S/T for tracker and server validation. L is not claimed; no attempt was recorded against a live system in this pass.

### 5.7 Styling, theme, and localization

- Global styles live in `src/styles/global.css`; research-specific styles in `research.css`; design tokens in `tokens.css`.
- `src/theme.ts` and `useTheme.ts` use `useSyncExternalStore`, persist the preference in `localStorage` under `theme`, and respond to system preference changes.
- The document `data-theme` attribute, `color-scheme`, and theme-color metadata are updated.
- `src/lib/english-validation.ts` installs English browser validation messages and an `en-US` document language.
- The reviewed UI is English-only. `tests/localization.test.js` contains localization-related checks; its exact assertions are part of the test suite, not a claim of full internationalization.

**Evidence:** S/T. No browser visual regression or accessibility audit was performed in this pass.

### 5.8 Frontend security responsibilities

The frontend is responsible for presenting the security state accurately, but it is not the security boundary:

- It never receives the session token as a JavaScript-readable value because the session cookie is HttpOnly.
- It can read the CSRF cookie by design and echoes the token in a header.
- It handles WebAuthn browser options and responses but does not verify signatures.
- It displays TOTP secrets and recovery codes only in the enrollment/regeneration responses; the server returns recovery codes only at those times.
- It removes the enrollment token from the visible URL after reading it.
- No use of `dangerouslySetInnerHTML` or `innerHTML` was found in `src/` or `server/` during the inspection.

**Evidence:** S. The last statement is a search result from the inspected snapshot, not a general proof that no DOM-based injection is possible.

---

## 6. Backend Architecture

### 6.1 Process startup

`server/index.js`:

1. Loads `dotenv/config`.
2. Calls `loadSecurityConfig()`.
3. Calls `createDevelopmentMailer(config)`.
4. On configuration or mailer failure, logs `Security configuration error.` and exits with status 1.
5. Constructs the app with Prisma and the mailer.
6. Listens on hardcoded `127.0.0.1:3000`.

There is no graceful shutdown handler, no clustering, and no signal-based connection draining in the reviewed source. The development mailer throws outside development, so the current entry point cannot start under `NODE_ENV=production`.

**Evidence:** S.

### 6.2 Middleware order

`createApp` applies middleware in this order:

1. Disable `X-Powered-By`.
2. Request ID middleware.
3. Safe JSON request logger.
4. Security headers.
5. JSON content-type enforcement when a body is present.
6. `express.json({ limit: config.requestBodyLimitBytes, strict: false })`.
7. Route handlers with route-specific session, CSRF, and rate-limit middleware.
8. Error mapping and JSON error envelope.
9. Not-found and unexpected-error handling.

The body parser’s `strict: false` accepts any JSON value, but handlers generally require a plain object and exact properties where specified.

**Evidence:** S.

### 6.3 Route-surface summary

The app defines **32 route entries**. “Session” means `requireSession`; “CSRF” means `requireCsrf`; “Limiter” names the request limiter. Exact-property validation is noted where used.

#### Public and account routes

| # | Method and path | Session | CSRF | Limiter | Request | Success response |
|---|---|---|---|---|---|---|
| 1 | `GET /api/health` | No | No | None | None | `200 { status: "ok" }` |
| 2 | `GET /api/auth/me` | Yes | No | None | None | `200` account state |
| 3 | `GET /api/auth/csrf` | Yes | No | None | None | `200 { csrfToken }` and CSRF cookie |
| 4 | `POST /api/auth/logout` | Optional | Conditional | None | None | `204` |
| 18 | `POST /api/auth/password/register` | No | No | Registration | Exact `{ email, password }` | `202` generic acceptance |
| 19 | `POST /api/auth/password/login` | No | No | Password login | Exact `{ email, password }` | `200` authenticated or TOTP-required |
| 20 | `POST /api/auth/password/change` | Yes | Yes | Authenticated mutation | Exact `{ currentPassword, newPassword }` | `200 { status: "password-changed", revokedSessions }` |
| 21 | `POST /api/auth/password/totp/verify` | No | Checked in handler | TOTP verify | Exact `{ code }` | `200` authenticated with `PASSWORD_TOTP` |
| 27 | `POST /api/auth/register` | No | No | Registration | Exact `{ email }` | `202` generic acceptance |

The password registration endpoint does not return a distinct “email already registered” response. The reviewed code maps duplicate-email creation to the same generic acceptance behavior. Older documentation that describes a `409` for this case is stale relative to this source.

#### Session and passkey management

| # | Method and path | Session | CSRF | Limiter | Request | Success response |
|---|---|---|---|---|---|---|
| 5 | `GET /api/sessions` | Yes | No | None | None | `200 { sessions }` |
| 6 | `POST /api/sessions/revoke-others` | Yes | Yes | Authenticated mutation | None | `200 { status, count }` |
| 7 | `POST /api/sessions/:id/revoke` | Yes | Yes | Authenticated mutation | UUID path parameter | `200 { status: "revoked", sessionId }` |
| 8 | `GET /api/credentials` | Yes | No | None | None | `200 { credentials }` |
| 9 | `PATCH /api/credentials/:id` | Yes | Yes | Authenticated mutation | Exact `{ name }`, max 100 characters | `200 { credential }` |
| 10 | `DELETE /api/credentials/:id` | Yes | Yes | Authenticated mutation | UUID path parameter | `200 { status: "revoked", credentialId }` |

Session and credential routes verify ownership through the authenticated user ID. Session revocation validates a UUID and only updates a session belonging to the current user. Passkey revocation locks the user row, verifies ownership and active state, refuses to revoke the last active passkey, revokes the user’s other sessions, and records an event.

#### Security events

| # | Method and path | Session | CSRF | Limiter | Request | Success response |
|---|---|---|---|---|---|---|
| 11 | `GET /api/security-events` | Yes | No | None | Query: `page`, `pageSize`, optional `eventType`, `from`, `to` | `200 { events, page, pageSize, total, totalPages }` |

The event service uses an allowlist of event types and a safe projection. The frontend event-type union includes some event types that the backend enum declares but the current handlers do not emit; see Chapters 12 and 15.

#### Research routes

| # | Method and path | Session | CSRF | Limiter | Request | Success response |
|---|---|---|---|---|---|---|
| 12 | `GET /api/research/experiments` | Yes | No | None | None | `200 { experiments }` |
| 13 | `POST /api/research/experiments` | Yes | Yes | **None** | Exact `{ name, authMethod }` | `201 { experiment }` |
| 14 | `POST /api/research/experiments/:experimentId/attempts` | Yes | Yes | **None** | Exact attempt fields | `201` new or `200` duplicate |
| 15 | `GET /api/research/summary` | Yes | No | None | Optional filters | `200` filters, counts, methods, timeline |
| 16 | `GET /api/research/attempts` | Yes | No | None | Pagination and optional filters | `200 { attempts, page, pageSize, total, totalPages }` |
| 17 | `GET /api/research/export.csv` | Yes | No | None | Optional filters | `200 text/csv` with attachment disposition |

The two research write endpoints require CSRF but have no request limiter in `server/app.js`. This is a deliberate observation about the reviewed source, not a recommendation that has been implemented.

#### TOTP routes

| # | Method and path | Session | CSRF | Limiter | Request | Success response |
|---|---|---|---|---|---|---|
| 22 | `GET /api/auth/totp/status` | Yes | No | None | None | `200` status object |
| 23 | `POST /api/auth/totp/enroll` | Yes | Yes | Authenticated mutation | Exact `{ currentPassword }` | `200` pending enrollment with provisioning data |
| 24 | `POST /api/auth/totp/confirm` | Yes | Yes | Authenticated mutation | Exact `{ code }` | `200` enabled status and one-time recovery codes |
| 25 | `DELETE /api/auth/totp` | Yes | Yes | Authenticated mutation | Exact `{ currentPassword, code, confirm }` | `200 { status: "disabled" }` |
| 26 | `POST /api/auth/totp/recovery-codes/regenerate` | Yes | Yes | Authenticated mutation | Exact `{ currentPassword, code }` | `200` regenerated recovery codes |

The TOTP handlers distinguish invalid password, password not set, not pending, not enabled, already enabled, expired enrollment, invalid code, invalid challenge, rate limiting, and service unavailability through the shared error classes.

#### Passkey routes

| # | Method and path | Session | CSRF | Limiter | Request | Success response |
|---|---|---|---|---|---|---|
| 28 | `POST /api/auth/passkey/enrollment-links` | No | No | Enrollment | Exact `{ email }` | `202` generic acceptance |
| 29 | `POST /api/auth/passkey/registration/options` | No | No | Passkey ceremony by IP | Exact `{ enrollmentToken }` | `200 { ceremonyId, options }` |
| 30 | `POST /api/auth/passkey/registration/verify` | No | No | Passkey ceremony by IP + ceremony | Exact `{ ceremonyId, response }` | `201 { status: "registered" }` |
| 31 | `POST /api/auth/passkey/login/options` | No | No | Passkey ceremony by IP | Empty object | `200 { ceremonyId, options }` |
| 32 | `POST /api/auth/passkey/login/verify` | No | No | Passkey ceremony by IP + ceremony | Exact `{ ceremonyId, response }` | `200` authenticated with `PASSKEY` |

Public WebAuthn endpoints do not use a session or CSRF token. Their security depends on the WebAuthn challenge, RP ID, expected origin, credential signature, user-verification flag, and single-use challenge consumption.

**Evidence:** S for route presence and middleware wiring in `server/app.js`; handler behavior is from the corresponding modules. T for test coverage defined in the test suite. No endpoint was exercised live in this pass.

### 6.4 Authentication and authorization pattern

- `requireSession` reads the configured session cookie, validates its canonical format, hashes it, looks up a non-revoked and non-expired session whose user is active, updates `last_seen_at` and `idle_expires_at`, and attaches `request.session` and `request.user`.
- Route handlers use `request.user.id` for ownership filters. They do not trust a user ID from the request body for session-bound operations.
- CSRF is enforced as route middleware on authenticated mutations, except `POST /api/auth/password/totp/verify`, which checks CSRF inside the handler, and `POST /api/auth/logout`, which checks CSRF only when a valid session exists.
- WebAuthn registration and login are public because the user has not completed authentication yet; they are protected by challenge validity and signature verification.

**Evidence:** S/T.

### 6.5 Input validation and response conventions

The backend uses several validation layers:

- `assertPlainObject` rejects arrays, `null`, and non-plain objects.
- `requireExactProperties` rejects missing and extra properties for handlers that require an exact shape.
- `requireString` rejects wrong types, overlong strings, and control characters; it trims unless empty is allowed.
- `normalizeEmail` enforces a custom local-part/domain syntax and lowercases the address.
- Password registration enforces 12–128 characters and no control characters.
- Login password must be non-empty, at most 128 characters, and free of control characters.
- UUID path parameters and research identifiers are pattern-checked.
- WebAuthn response fields are checked for expected structure and base64url encoding before verification.
- Research timestamps, integers, methods, outcomes, categories, and cross-field relationships are checked.

Responses use JSON. Authenticated mutation responses and resource lists set `Cache-Control: no-store` in the handlers reviewed. The shared middleware also sets `Cache-Control: no-store` on API responses.

**Evidence:** S/T.

### 6.5.1 Research attempt validation

The research write path has its own validation rules:

- Experiment creation requires exactly `{ name, authMethod }`, with a name of 1–120 characters and one of the three authentication methods.
- Attempt creation requires exactly `clientAttemptId`, `authMethod`, `startedAt`, `completedAt`, `durationMs`, `outcome`, and `errorCategory`.
- `clientAttemptId` is a UUID. The pair `(experiment_id, client_attempt_id)` is unique, so a retry can return the duplicate response instead of creating another row.
- The attempt’s authentication method must match the selected experiment.
- Outcomes are limited to `SUCCESS`, `FAILURE`, `CANCELLED`, `EXPIRED`, and `ERROR`.
- Error categories are limited to `INVALID_CREDENTIALS`, `INVALID_TOTP`, `INVALID_PASSKEY`, `RATE_LIMITED`, `USER_CANCELLED`, `EXPIRED_CHALLENGE`, `NETWORK_ERROR`, `SERVER_ERROR`, and `OTHER`.
- The outcome and category must be compatible; `SUCCESS` cannot carry an error category.
- Completion cannot be before start; duration must be between 0 and 30 minutes; the wall-clock span must also be at most 30 minutes; and the difference between the declared duration and the wall-clock span must be within five minutes.
- Timestamps must fall within the allowed window relative to the experiment start and current server time, with a five-minute tolerance.
- The experiment must belong to the authenticated user and match the method.
- CSV export prefixes values beginning with `=`, `+`, `-`, `@`, tab, or carriage return with an apostrophe to reduce spreadsheet formula injection.

These checks improve data quality and limit accidental corruption. They do **not** prove that the attempt happened, because the browser supplies all timing and outcome fields and the server does not join them to a live authentication transcript.

**Evidence:** S/T.

### 6.6 Request rate limiting

All request limiters are process-local fixed-window counters. The default window is 15 minutes. Keys are derived with an unkeyed SHA-256 digest, base64url-encoded and truncated to 22 characters, so raw emails and IP addresses are not retained as map keys.

| Limiter | Default maximum | Key material | Applies to |
|---|---:|---|---|
| Registration | 20 per window | IP + normalized email | Password registration, passkey account creation |
| Enrollment | 20 per window | IP + normalized email | Passkey enrollment-link requests |
| Passkey ceremony | 60 per window | IP for options; IP + ceremony ID for verify | Passkey registration/login options and verification |
| Password login | 60 per window | IP + normalized email | Password login requests |
| TOTP verify | 40 per window | IP + TOTP challenge cookie | TOTP login verification |
| Authenticated mutation | 120 per window | User ID + IP | Selected authenticated mutations |

Separate in-memory failure limiters add:

- password login: 5 failures per email, 20 per IP, with a 15-minute failure window and a 15-minute block;
- TOTP management/login: 5 failures per user, 20 per IP, with the same window and block defaults.

The limiter implementation explicitly documents that state is not shared across Node processes, restarts, or multiple instances. `app.js` does not set Express `trust proxy`; `clientAddress` uses `request.ip` or the socket address. Behind a reverse proxy, rate-limit keys may collapse to the proxy address unless the deployment is changed.

The following surfaces have **no request limiter** in the reviewed route table: health, current-account, CSRF, logout, all GET endpoints, and both research write endpoints. The password/login and TOTP failure limiters are separate from these request limiters.

**Evidence:** S/T for limiter behavior. The rate-limit tests are defined but were not executed in this pass.

---

## 7. Database Architecture

### 7.1 Data model overview

The Prisma schema defines **12 existing tables**:

1. `users`
2. `passkey_credentials`
3. `passkey_enrollment_grants`
4. `passkey_registration_challenges`
5. `passkey_authentication_challenges`
6. `totp_credentials`
7. `totp_login_challenges`
8. `totp_recovery_codes`
9. `sessions`
10. `security_events`
11. `research_experiments`
12. `research_attempts`

The application does not currently create any other application table. The previously discussed `research_attempt_sessions`, `email_tokens`, and `email_verified_at` tables are **not present** in the schema or migrations. They must not be documented as existing.

### 7.2 Entity-relationship diagram

```mermaid
erDiagram
    USER ||--o{ PASSKEY_CREDENTIAL : owns
    USER ||--o{ PASSKEY_ENROLLMENT_GRANT : receives
    USER ||--o{ PASSKEY_REGISTRATION_CHALLENGE : starts
    USER ||--o| TOTP_CREDENTIAL : configures
    USER ||--o{ TOTP_LOGIN_CHALLENGE : receives
    USER ||--o{ TOTP_RECOVERY_CODE : owns
    USER ||--o{ SESSION : has
    USER ||--o{ SECURITY_EVENT : generates
    USER ||--o{ RESEARCH_EXPERIMENT : creates
    RESEARCH_EXPERIMENT ||--o{ RESEARCH_ATTEMPT : contains
    SESSION ||--o{ SECURITY_EVENT : references
    PASSKEY_AUTHENTICATION_CHALLENGE {
        uuid id
        bytes challenge
        timestamptz created_at
        timestamptz expires_at
        timestamptz consumed_at
    }
    USER {
        uuid id
        varchar email
        text password_hash
        enum status
        timestamptz deleted_at
    }
    PASSKEY_CREDENTIAL {
        uuid id
        uuid user_id
        bytes credential_id
        bytes public_key
        bigint sign_counter
        boolean backup_eligible
        boolean backup_state
        enum device_type
        enum attachment
        enum_array transports
        bytes aaguid
        varchar label
        timestamptz last_used_at
        timestamptz revoked_at
    }
    TOTP_CREDENTIAL {
        uuid id
        uuid user_id
        bytes secret_ciphertext
        bytes nonce
        bytes auth_tag
        int key_version
        boolean enabled
        timestamptz confirmed_at
        timestamptz pending_expires_at
        bigint last_used_step
    }
    SESSION {
        uuid id
        uuid user_id
        bytes token_hash
        enum auth_method
        timestamptz created_at
        timestamptz last_seen_at
        timestamptz idle_expires_at
        timestamptz expires_at
        timestamptz revoked_at
        enum revocation_reason
    }
    SECURITY_EVENT {
        uuid id
        uuid user_id
        uuid session_id
        enum event_type
        enum auth_method
        enum outcome
        varchar reason_code
        timestamptz created_at
    }
    RESEARCH_EXPERIMENT {
        uuid id
        uuid user_id
        varchar name
        enum auth_method
        timestamptz created_at
    }
    RESEARCH_ATTEMPT {
        uuid id
        uuid experiment_id
        uuid user_id
        enum auth_method
        uuid client_attempt_id
        timestamptz started_at
        timestamptz completed_at
        int duration_ms
        enum outcome
        enum error_category
    }
```

The four challenge/grant/code tables omitted from the diagram for readability are:

- `PASSKEY_ENROLLMENT_GRANT`: user, 32-byte token hash, creation/expiry/consumption timestamps.
- `PASSKEY_REGISTRATION_CHALLENGE`: user, 32-byte challenge, creation/expiry/consumption timestamps.
- `TOTP_LOGIN_CHALLENGE`: user, 32-byte token hash, creation/expiry/consumption timestamps, failed-attempt count and last-failure time.
- `TOTP_RECOVERY_CODE`: user, 32-byte code hash, creation and use timestamps.

**Evidence:** S. The diagram reflects `prisma/schema.prisma`. It is a logical model, not a claim that a live database currently has every migration applied.

### 7.3 Table purposes and key relationships

| Table | Purpose | Key constraints and relationships |
|---|---|---|
| `users` | Account identity, password hash, status, soft-delete timestamp. | Unique email; `status` is `ACTIVE` or `DISABLED`; deleted users must be `DISABLED`; password hash nullable so passkey-only accounts are possible. |
| `passkey_credentials` | Registered WebAuthn credentials. | Unique credential ID; user foreign key; public key, counter, backup flags, device type, attachment, transports, AAGUID, label, last-used and revoked timestamps. |
| `passkey_enrollment_grants` | One-time permission to begin passkey registration for an email. | Unique token hash; user foreign key; expiry and one-time consumption. |
| `passkey_registration_challenges` | WebAuthn registration ceremony state. | Unique challenge; user foreign key; expiry and one-time consumption. |
| `passkey_authentication_challenges` | Discoverable-login WebAuthn ceremony state. | Unique challenge; expiry and one-time consumption. It has no user foreign key because the user is identified by the selected credential during authentication. |
| `totp_credentials` | One TOTP configuration per password account. | Unique user ID; encrypted secret, nonce, authentication tag, key version, enabled flag, confirmation time, pending expiry, last used time step. |
| `totp_login_challenges` | Pending TOTP step after password verification. | Unique token hash; user foreign key; expiry/consumption; failed-attempt count and last-failure timestamp. |
| `totp_recovery_codes` | Hashed single-use recovery codes. | Unique `(user_id, code_hash)`; user foreign key; used timestamp. |
| `sessions` | Server-side session records. | Unique token hash; user foreign key; authentication method; created, last-seen, idle-expiry, absolute-expiry, revocation fields. |
| `security_events` | Audit-style event records. | Optional user and session foreign keys; event type, method, outcome, reason code, timestamp. |
| `research_experiments` | Named research cohorts. | User foreign key; name 1–120 characters; auth method; composite uniqueness `(id, user_id, auth_method)`. |
| `research_attempts` | Client-reported timing and outcome records. | Composite foreign key to the owning experiment/user/method; unique `(experiment_id, client_attempt_id)` for idempotency; timing, outcome, and category checks. |

### 7.4 Database constraints and checks

The create-only migrations add database checks in addition to application validation. The checks inspected include:

**Users**

- email is normalized (equal to lower/trimmed form) and non-empty;
- a deleted timestamp requires `DISABLED` status.

**Passkey credentials**

- credential ID and public key are non-empty;
- AAGUID is either null or 16 bytes;
- sign counter is non-negative;
- `backup_state` implies `backup_eligible`.

**TOTP credentials**

- key version is positive;
- nonce is 12 bytes;
- authentication tag is 16 bytes;
- ciphertext is non-empty;
- enabled implies `confirmed_at`;
- last used step is non-negative when present.

**Sessions**

- token hash is 32 bytes;
- absolute expiry is after creation;
- idle expiry is after creation;
- idle expiry does not exceed absolute expiry;
- idle expiry is after last-seen time;
- revocation fields are internally consistent.

**Enrollment grants, registration challenges, and authentication challenges**

- token hashes/challenges are 32 bytes;
- expiry is after creation;
- consumption timestamps are not after expiry where the check is defined;
- uniqueness on token hash/challenge.

**TOTP login challenges and recovery codes**

- token hash is 32 bytes; failed attempts non-negative;
- recovery code hash is 32 bytes;
- unique `(user_id, code_hash)`.

**Research**

- experiment name length 1–120;
- completion is not before start;
- duration is between 0 and 1,800,000 ms;
- a `SUCCESS` outcome cannot carry an error category;
- composite foreign key ensures the attempt’s experiment belongs to the same user and authentication method.

**Evidence:** S for schema and migration text. The checks were not exercised against a live database in this pass.

### 7.5 Migration history

| Migration | Key operations |
|---|---|
| `20261129104653_init` | Creates the core enums and five tables: `users`, `passkey_credentials`, `totp_credentials`, `sessions`, `security_events`; adds unique indexes, lookup indexes, foreign keys, and check constraints. |
| `20261129133822_passkey_enrollment` | Adds `CABLE` and `SMART_CARD` transport enum values; creates `passkey_enrollment_grants` and `passkey_registration_challenges`. |
| `20261130191330_add_passkey_authentication_challenges` | Despite its name, the inspected SQL resets session idle and absolute expiry defaults to 30 minutes and 8 hours. |
| `20261203120000_add_missing_passkey_authentication_challenges` | Creates `passkey_authentication_challenges`, its unique challenge index, expiry/consumption indexes, and checks. |
| `20261203170000_add_password_totp_two_factor` | Adds TOTP success/recovery event enum values; adds `pending_expires_at`; creates `totp_login_challenges` and `totp_recovery_codes`. |
| `20261203190000_add_research_dashboard` | Adds research enums; creates `research_experiments` and `research_attempts`; adds composite uniqueness, foreign key, checks, and indexes. |

`prisma/migrations/migration_lock.toml` is present. The migrations are create-only in style; this document did not apply, roll back, or edit any migration.

**Evidence:** S. The naming mismatch in `20261130191330` is visible in the migration SQL and is noted rather than silently corrected.

### 7.6 Tables that do not exist

The following are **not** in the schema or migrations and must not be treated as implemented:

- `research_attempt_sessions`
- `email_tokens`
- `email_verified_at` columns or equivalents
- rate-limit or idempotency tables
- session-metadata tables for device/user-agent tracking
- audit-export tables
- password-reset token tables

If these appear in older design notes, they are proposals, not current database state.

### 7.7 Data lifecycle and retention

- **Users:** persist indefinitely in the reviewed schema. There is no account deletion or disable API. `deleted_at` and `DISABLED` are modeled but not exposed by an account-management route.
- **Passkeys:** revocation sets `revoked_at`; records are retained. The list endpoint includes revoked credentials.
- **Sessions:** expiry and revocation are recorded, but no cleanup job deletes old rows.
- **Security events:** retained; no retention or archival job.
- **Challenges, grants, and TOTP login challenges:** rows have expiry and consumption timestamps, but no scheduled cleanup job was found. Expired rows can remain.
- **Recovery codes:** rows have `used_at`; replaced code sets are deleted during regeneration/disable flows according to the TOTP implementation. No separate retention job.
- **Research attempts:** retained; user-scoped; no deletion route. CSV export is generated on demand.

There is no database-level cascade delete for user data. Foreign keys restrict deletion. Together with the absence of account deletion routes, this means the reviewed system has no implemented data-erasure workflow.

**Evidence:** S/N.

---

## 8. Authentication Flows

### 8.1 Password registration

**Endpoint:** `POST /api/auth/password/register`  
**Evidence:** S/T

1. The request body must contain exactly `email` and `password`.
2. Email is normalized and syntax-checked.
3. Password is checked for 12–128 characters and absence of control characters.
4. The password is hashed with Argon2id using memory cost 19,456 KiB, time cost 2, parallelism 1, and a 32-byte output.
5. A transaction creates the user and a `USER_REGISTERED` security event.
6. If the email already exists, the same generic acceptance response is returned. The exact implementation maps the unique-constraint case to the generic path rather than a distinct `409`.
7. The endpoint returns `202` with a generic message. It does not sign the user in and does not send a verification email.

The account is immediately usable for password login after creation. There is no evidence that email ownership was verified.

### 8.2 Password-only login

**Endpoint:** `POST /api/auth/password/login`  
**Evidence:** S/T

1. The request must contain exactly `email` and `password`.
2. The per-IP/per-email request limiter is applied.
3. The separate failure limiter checks the email and IP keys. A blocked key returns an authentication rate-limit error and records an event.
4. The user is looked up by normalized email. If no user exists, a dummy Argon2id verification is performed to reduce trivial timing differences.
5. Password verification uses Argon2id.
6. On failure, a `LOGIN_FAILED` event is written with a reason code; the response is a generic invalid-credentials error.
7. On success, the server checks whether an enabled TOTP credential exists.
8. If TOTP is enabled, the login does not create a session yet. It creates a TOTP login challenge, sets the TOTP challenge cookie and CSRF cookie/token, and returns a TOTP-required response.
9. If TOTP is not enabled, `createSession` creates a session with auth method `PASSWORD`, writes `LOGIN_SUCCEEDED`, sets the session and CSRF cookies, and returns the authenticated account.

The reviewed source does not return different messages for “unknown email” and “wrong password.” The dummy hash reduces, but does not mathematically eliminate, timing side channels.

### 8.3 Password + TOTP login

**Endpoints:** `POST /api/auth/password/login`, `GET /api/auth/csrf`, `POST /api/auth/password/totp/verify`  
**Evidence:** S/T

1. The password step succeeds and the server creates a TOTP login challenge.
2. The challenge token is 32 random bytes, stored as a SHA-256 hash, and expires after the configured TOTP challenge TTL (default 5 minutes).
3. The challenge is associated with the user and tracked with a failed-attempt counter.
4. The server returns `{ status: "totp-required", csrfToken, expiresAt }` and sets the challenge cookie and CSRF cookie. The frontend obtains or reuses the CSRF token and displays the code form.
5. The user submits a six-digit code (or a recovery code in the appropriate format) with the CSRF header.
6. The verify handler checks CSRF first, reads the challenge cookie, validates the challenge and user eligibility, and applies TOTP failure/request limiters.
7. For a TOTP code, the server decrypts the secret (AES-256-GCM), checks the code with a ±1 time-step window, and rejects a step that is not greater than `lastUsedStep`.
8. On success, a transaction advances `lastUsedStep`, consumes the challenge, and writes `TOTP_VERIFICATION_SUCCEEDED`.
9. For a recovery code, the server hashes the submitted code with the configured pepper, finds an unused matching row, marks it used, consumes the challenge, and writes `RECOVERY_CODE_USED`.
10. Session creation uses auth method `PASSWORD_TOTP`. The session and CSRF cookies are set, and the response is authenticated.
11. On failure, the challenge failure counter is incremented inside a transaction. At the configured maximum (default 5), the challenge is consumed, the cookie is cleared, and a rate-limit response is returned. A failed verification event is recorded.

The TOTP path does not authenticate a passkey. Conversely, a passkey login does not ask for TOTP. If an account has both methods, the two login paths have different factor requirements.

### 8.4 TOTP enrollment, confirmation, recovery codes, and disable

**Evidence:** S/T

**Status:** `GET /api/auth/totp/status` returns whether TOTP is enabled, pending, confirmed, the pending expiry, and the remaining recovery-code count.

**Enrollment:** `POST /api/auth/totp/enroll`

1. Requires an authenticated session and CSRF.
2. Requires the current password and verifies it.
3. Requires a password account. A passkey-only account receives a password-not-set error.
4. Rejects an account that already has TOTP enabled.
5. Generates a 20-byte TOTP secret, encodes it as base32, encrypts it with AES-256-GCM using the configured 32-byte key, and stores nonce, tag, ciphertext, and key version.
6. Upserts a pending TOTP credential with a default 10-minute enrollment expiry.
7. Writes `TOTP_ENROLLMENT_STARTED`.
8. Returns the pending status, the secret, an `otpauth://` URI, a QR data URL, and the expiry time. This is the provisioning material the user needs to add the account to an authenticator.

**Confirmation:** `POST /api/auth/totp/confirm`

1. Requires session and CSRF.
2. Requires exactly a six-digit `code`.
3. Rejects when there is no pending credential, when TOTP is already enabled, or when the pending enrollment has expired.
4. Verifies the code against the pending secret and replay state.
5. Enables the credential, sets `confirmed_at`, clears the pending expiry, replaces the recovery-code set, and writes `TOTP_ENABLED`.
6. Returns the enabled status and the recovery codes. The reviewed UI displays these codes for one-time capture.

**Disable:** `DELETE /api/auth/totp`

1. Requires session, CSRF, exact `{ currentPassword, code, confirm }`.
2. Verifies the password and a current TOTP code (or the implemented management verification path).
3. Advances the replay step, deletes TOTP login challenges, deletes recovery codes and the TOTP credential, revokes other sessions, and writes `TOTP_DISABLED`.
4. Returns `{ status: "disabled" }`.

**Regenerate recovery codes:** `POST /api/auth/totp/recovery-codes/regenerate`

1. Requires session, CSRF, exact `{ currentPassword, code }`.
2. Verifies the password and current TOTP code.
3. Advances the replay step, replaces the recovery-code set, and writes `RECOVERY_CODES_REGENERATED`.
4. Returns the new codes once.

The TOTP implementation has both database-level and in-memory protections. The in-memory failure limiters do not survive restart and are not shared across processes.

### 8.5 Passkey account registration by email

**Endpoint:** `POST /api/auth/register`  
**Evidence:** S/T

1. The body must contain exactly `email`.
2. The email is normalized.
3. A transaction creates a user and a `USER_REGISTERED` event.
4. A duplicate email is treated through the same generic acceptance path rather than a distinct enumeration signal.
5. The response is `202` with a generic acceptance message.

This endpoint creates an account record but does not prove email ownership and does not itself register a passkey. The user must subsequently use an enrollment link to register a credential.

### 8.6 Passkey enrollment link and registration

**Endpoints:** `POST /api/auth/passkey/enrollment-links`, `POST /api/auth/passkey/registration/options`, `POST /api/auth/passkey/registration/verify`  
**Evidence:** S/T

**Link request**

1. Requires exactly `{ email }`.
2. Looks up an eligible active user.
3. Generates a 32-byte enrollment token and stores only its SHA-256 hash with a default 10-minute TTL.
4. Sends an email through the development mailer. The link is built from the configured WebAuthn origin plus `/register-passkey#token=...`.
5. Always returns the same generic `202` message, whether or not an eligible account exists.
6. The development mailer refuses to be constructed outside development, so this flow has no production email path in the reviewed source.

**Browser opening the link**

1. The SPA reads the token from the URL fragment.
2. It removes the token from the visible URL.
3. It requests registration options with the token.

**Registration options**

1. Requires exactly `{ enrollmentToken }`.
2. Validates the canonical 32-byte token and looks up the grant, user, and active passkey count.
3. Rejects a missing, consumed, expired, or ineligible grant.
4. Generates a 32-byte WebAuthn challenge and options with:
   - RP ID from configuration,
   - expected origin from configuration,
   - attestation `none`,
   - resident key required,
   - user verification required.
5. Atomically claims the grant with a conditional update setting `consumed_at` bounded by the expiry.
6. Creates a registration challenge record and returns `{ ceremonyId, options }`.

**Registration verification**

1. Requires exactly `{ ceremonyId, response }`.
2. Loads the challenge and user, rejects missing/consumed/expired/ineligible state, and atomically claims the challenge.
3. Calls `@simplewebauthn/server` verification with the expected challenge, origin, RP ID, and registration type.
4. The registration response must satisfy the configured user-presence and user-verification requirements.
5. The credential is mapped and stored in a transaction that locks the user row, creates the credential, and writes `PASSKEY_REGISTERED`.
6. Returns `201 { status: "registered" }` or a mapped failure event/error.
7. It does not automatically create a session. The user signs in through the passkey login flow.

The enrollment token is a bearer capability delivered by email. In this prototype, email delivery is Mailpit-only; there is no email ownership verification separate from possession of that development mailbox.

### 8.7 Passkey login

**Endpoints:** `POST /api/auth/passkey/login/options`, `POST /api/auth/passkey/login/verify`  
**Evidence:** S/T

1. The options request accepts an empty object and generates discoverable-authentication options.
2. A 32-byte challenge is stored with a default 120-second TTL and returned with a ceremony ID.
3. The browser invokes `navigator.credentials.get` through `@simplewebauthn/browser`.
4. The verify request must contain exactly `{ ceremonyId, response }`.
5. The server loads the challenge, rejects missing/consumed/expired state, and atomically claims it.
6. The response is checked for basic structure and base64url encoding.
7. The credential is looked up by credential ID. Missing, revoked, or inactive-user credentials are rejected.
8. If a `userHandle` is present, it must match the credential owner’s user ID.
9. The stored sign counter is checked for unsafe state. The assertion is verified with the expected challenge, origin, RP ID, credential public key, and user-verification requirement.
10. A counter regression is detected when the stored and new counters are both positive and the new counter is not greater than the stored counter.
11. The counter is updated conditionally.
12. A session is created with auth method `PASSKEY`, cookies are set, and the response identifies the user and method.
13. Failure paths write `PASSKEY_AUTHENTICATION_FAILED`; a counter anomaly writes `PASSKEY_COUNTER_ANOMALY`. Invalid or expired challenges do not produce a success path.

The authentication challenge table is not bound to a user ID before verification. The selected credential identifies the user during verification, and the signature must validate against that credential’s stored public key.

### 8.8 Logout

**Endpoint:** `POST /api/auth/logout`  
**Evidence:** S/T

1. The route has no global session middleware.
2. If no session token or no valid session exists, the handler returns `204` without revealing whether a session existed.
3. If a valid session exists, CSRF is required.
4. A transaction revokes the session, records `LOGOUT_SUCCEEDED`, and clears the session and CSRF cookies.
5. The response is `204`.

Logout is idempotent from the client’s perspective. An invalid cookie or expired session does not produce an error response.

### 8.9 Account-security operations

| Operation | Behavior | Evidence |
|---|---|---|
| Change password | Requires current password and new password; verifies current password; hashes the new password; performs an optimistic compare-and-swap update; revokes other sessions; records `PASSWORD_CHANGED`; returns the revoked-session count. | S/T |
| Revoke one session | Validates UUID, updates an owned active session, records `SESSION_REVOKED`, clears cookies if the current session was revoked. | S/T |
| Revoke all other sessions | Revokes all active sessions except the current one, one at a time inside a transaction, recording events. | S/T |
| Rename passkey | Requires exact `{ name }`, maximum 100 characters; checks ownership; returns the updated credential. | S/T |
| Revoke passkey | Locks the user, checks ownership, refuses when the account has only one active passkey, sets `revoked_at`, revokes other sessions, records `PASSKEY_REVOKED`. | S/T |
| Enable TOTP | Password-only prerequisite, password verification, pending secret, confirmation code, one-time recovery codes. | S/T |
| Disable TOTP | Password + current code + explicit confirmation; deletes TOTP state and recovery codes; revokes other sessions. | S/T |
| Regenerate recovery codes | Password + current code; replaces the set; returns new codes once. | S/T |

The last-passkey guard is based on the count of active passkeys, not on whether the account also has a password. A password account with exactly one passkey therefore cannot revoke that passkey through this route, even though password login would remain available. This is a source-level behavior worth noting in usability and recovery reviews.

---

## 9. Session Management

### 9.1 Token generation and storage

- Session tokens are generated with 32 cryptographically random bytes and encoded as base64url, producing 43 characters.
- The accepted token pattern is exactly 43 characters from the base64url alphabet. Validation also decodes the token and requires that re-encoding produces the same canonical string and a 32-byte result.
- The database stores only a SHA-256 hash of the token in a 32-byte `BYTEA` column.
- The raw token is returned to the browser only in the session cookie.
- Session records include the user ID, authentication method, creation time, last-seen time, idle expiry, absolute expiry, revocation time, and revocation reason.

**Evidence:** S/T.

### 9.2 Cookie attributes

The session cookie is constructed manually rather than through a session middleware package.

| Attribute | Behavior |
|---|---|
| Name | `SESSION_COOKIE_NAME`, default `passkey_session`. |
| Value | Raw session token. |
| `Path` | `/`. |
| `HttpOnly` | Always set. |
| `SameSite` | Configurable; default `strict`; `None` is rejected outside production. |
| `Max-Age` | Minimum of the session’s remaining lifetime and the configured maximum age; default configured maximum is 8 hours. |
| `Secure` | Set only when production configuration is active. |
| `Domain` | Not set. |
| Prefix | No `__Host-` prefix. |

The CSRF cookie is intentionally different: it is readable by JavaScript and is used in the double-submit pattern. The TOTP challenge cookie is separate from the session cookie and is named from the session cookie name plus a suffix.

**Evidence:** S.

### 9.3 Session creation

`createSession` runs a transaction that:

1. Locks the user row with `SELECT ... FOR UPDATE`.
2. Requires the user to be `ACTIVE` and not soft-deleted.
3. Creates the session record with the selected auth method.
4. Writes a `LOGIN_SUCCEEDED` event.
5. Returns the raw token and the created session projection.

If the user is not eligible, the transaction throws `USER_NOT_ELIGIBLE`. The login handlers map this into their response paths; the raw token is not stored in the database.

**Evidence:** S/T.

### 9.4 Session validation and sliding idle expiry

On each authenticated request:

1. The cookie parser reads the configured cookie.
2. The token format and canonical encoding are checked.
3. The token hash is looked up in a session that is not revoked, whose absolute and idle expirations are in the future, and whose user is active and not deleted.
4. A conditional SQL update sets `last_seen_at = clock_timestamp()` and `idle_expires_at = LEAST(clock_timestamp() + 30 minutes, expires_at)`.
5. The update repeats the revocation, absolute-expiry, idle-expiry, and active-user conditions.
6. If the update affects exactly one row, the session is loaded with user identity fields and attached to the request.

The use of database time (`clock_timestamp()`) avoids relying on the Node process clock for the sliding window. The idle expiry cannot be extended beyond the absolute expiry.

**Evidence:** S/T.

### 9.5 Session lifecycle

```mermaid
stateDiagram-v2
    [*] --> Anonymous
    Anonymous --> Challenge: password accepted with TOTP enabled
    Challenge --> Authenticated: valid TOTP or recovery code
    Challenge --> Anonymous: challenge expired, consumed, or failed
    Anonymous --> Authenticated: password accepted without TOTP
    Anonymous --> Authenticated: valid passkey assertion
    Authenticated --> Authenticated: request refreshes last_seen and idle expiry
    Authenticated --> Revoked: logout
    Authenticated --> Revoked: revoke this session
    Authenticated --> Revoked: revoke other sessions
    Authenticated --> Revoked: password changed
    Authenticated --> Revoked: passkey revoked
    Authenticated --> Revoked: TOTP disabled
    Authenticated --> Expired: absolute expiry
    Authenticated --> Expired: idle expiry
    Revoked --> [*]
    Expired --> [*]
```

**Evidence:** S. “Authenticated → Revoked: revoke other sessions” means other sessions are revoked; the current session performing that action remains authenticated. “Password changed” revokes other sessions while retaining the current one. These distinctions are important when interpreting the diagram.

### 9.6 Lifetime policy

| Parameter | Default | Source behavior |
|---|---:|---|
| Idle timeout | 30 minutes | `validateSession` extends idle expiry on activity, capped at absolute expiry. |
| Absolute timeout | 8 hours | Stored in `expires_at`; cannot be extended by idle refresh. |
| Cookie maximum age | 8 hours | `createSessionCookie` uses the smaller of remaining session lifetime and configured maximum. |
| TOTP challenge TTL | 5 minutes | Separate challenge record and cookie. |
| Passkey challenge TTL | 120 seconds | Separate challenge record. |
| Enrollment grant TTL | 10 minutes | Separate grant record. |
| TOTP enrollment TTL | 10 minutes | Pending TOTP credential. |

The session defaults are also reflected in database defaults set by the migration history. Application code and database defaults must remain aligned; this document did not run a consistency check against a live database.

**Evidence:** S.

### 9.7 Revocation behavior

| Trigger | What is revoked | Current session | Event |
|---|---|---|---|
| Logout | The presented session. | Cleared. | `LOGOUT_SUCCEEDED` |
| Revoke this session | The selected owned session. | Cleared if it is the current session. | `SESSION_REVOKED` |
| Revoke other sessions | All active sessions except the current one. | Retained. | `SESSION_REVOKED` per session |
| Change password | All active sessions except the current one. | Retained. | `PASSWORD_CHANGED` plus revocation events |
| Revoke passkey | All active sessions except the current one. | Retained. | `PASSKEY_REVOKED` plus revocation events |
| Disable TOTP | All active sessions except the current one. | Retained. | `TOTP_DISABLED` plus revocation events |

Revocation is performed with conditional updates (`revoked_at IS NULL`) and ownership filters. The “revoke others” helper iterates through matching sessions and records an event only when a conditional update succeeds.

**Evidence:** S/T.

### 9.8 Session-management gaps

- No cleanup job deletes expired or revoked session rows.
- No device/user-agent/IP metadata is stored for the session list.
- No session rotation occurs on a general privilege change; the current session is retained while other sessions are revoked.
- There is no “sign out everywhere including this device” operation in the reviewed UI, though revoking the current session and other sessions separately is possible.
- The CSRF token is not rotated when other sessions are revoked; it is tied to the current session’s CSRF cookie and expiry.
- Session-list and revoke handlers use application time for some comparisons and database time for session validation; clock-skew assumptions are a deployment concern.
- Rate limiting for authenticated mutations is process-local, so a multi-instance deployment would not share session-management throttling.

**Evidence:** S. These are source observations, not claims that the behavior is exploitable in the current single-process development setup.

---

## 10. Security Architecture and Control Matrix

### 10.1 Security layers

The application uses overlapping controls:

1. **Transport and browser boundary:** same-origin development proxy, SameSite cookies, JSON content-type requirement, no CORS middleware.
2. **Request admission:** request IDs, security headers, body-size limit, content-type enforcement, route rate limits.
3. **Session authentication:** opaque random session tokens, SHA-256 storage, HttpOnly cookie, active-user checks.
4. **CSRF:** double-submit cookie and header for authenticated mutations.
5. **Credential verification:** Argon2id for passwords; WebAuthn signature and challenge verification for passkeys; TOTP for the password second factor.
6. **State integrity:** transactional row locks, conditional updates, single-use challenge/grant claims, unique constraints, database checks.
7. **Authorization:** user-scoped queries and ownership checks for sessions, passkeys, TOTP state, security events, and research data.
8. **Secrets at rest:** password hashes, TOTP ciphertext, hashed recovery codes, hashed session/enrollment/challenge tokens.
9. **Observability:** structured safe request logs and security-event records.
10. **Research integrity:** schema validation, idempotency, ownership, timing bounds, metrics, CSV escaping.

### 10.2 Control matrix

| Control area | Implemented mechanism | Evidence | Limitations |
|---|---|---|---|
| Password storage | Argon2id, 19,456 KiB memory, time cost 2, parallelism 1, 32-byte hash. | S/T | Parameters are hardcoded; no rehash-on-login migration was observed. |
| Unknown-account timing | Dummy Argon2id hash verification for missing users. | S/T | Reduces, but does not prove elimination of, timing differences. |
| Password input | 12–128 characters; no control characters; login password non-empty and bounded. | S/T | No breached-password list or composition policy. |
| Email validation | Custom syntax check; normalization to lowercase; database normalization check. | S/T | No email ownership verification. |
| Generic registration response | Duplicate-email and new-account paths share the generic acceptance behavior. | S/T | Older docs claim a distinct `409`; current source is authoritative. |
| Session token | 32 random bytes, base64url, canonical 43-character validation, SHA-256 storage. | S/T | No token rotation on every request; no device binding. |
| Session cookie | HttpOnly, SameSite, path, max age, Secure in production. | S/T | No `__Host-` prefix; production path currently blocked by the mailer. |
| Sliding idle timeout | Database-time update capped by absolute expiry. | S/T | No cleanup of stale rows. |
| CSRF | Double-submit cookie plus timing-safe header comparison. | S/T | CSRF cookie is JavaScript-readable by design; XSS would undermine it. |
| CSRF coverage | Authenticated mutations; TOTP verify checks inside handler; logout only when a valid session exists. | S/T | Research writes have CSRF but no rate limit; login itself has no CSRF but requires JSON and has no CORS. |
| Request size | Configurable body limit, default 16,384 bytes. | S/T | Does not limit query-string complexity. |
| Content type | Requests with a body must be JSON. | S/T | Does not replace semantic validation. |
| Request rate limiting | Six fixed-window limiters with hashed keys. | S/T | Process-local; no shared store; no limiter on GETs, logout, or research writes. |
| Login failure limiting | 5 per email/user and 20 per IP, 15-minute window and block. | S/T | In-memory; reset on process restart; not shared. |
| WebAuthn registration | Challenge, origin, RP ID, type, user presence, user verification, `none` attestation. | S/T | No attestation trust policy; no real authenticator run in this pass. |
| WebAuthn login | Discoverable credentials, challenge claim, credential lookup, userHandle check, counter checks, conditional counter update. | S/T | Challenge is not user-bound before verification; no live browser run. |
| Enrollment grant | 32-byte bearer token, SHA-256 hash, 10-minute TTL, single use. | S/T | Delivered through development Mailpit only. |
| TOTP secret at rest | AES-256-GCM, 12-byte nonce, 16-byte tag, 32-byte key, key version. | S/T | Key management/rotation procedures are not implemented beyond a version field. |
| TOTP verification | SHA-1 HOTP, 6 digits, 30-second period, ±1 window, `lastUsedStep` replay rejection. | S/T | TOTP is phishing-relayable and not phishing-resistant; no live authenticator run. |
| Recovery codes | 10 random 10-byte codes by default (configurable 10–20), HMAC-SHA256 with pepper, single use. | S/T | If both TOTP device and codes are lost, no self-service recovery flow exists. |
| Authorization | User ID from validated session; ownership filters on sessions, credentials, TOTP, research. | S/T | No role-based admin model. |
| SQL injection resistance | Prisma parameterization and tagged-template raw SQL. | S | Raw SQL must continue to use parameters; deployment DB permissions are outside this review. |
| Database constraints | Check constraints, unique indexes, foreign keys, composite ownership FK for research. | S | Defined in schema/migrations; not verified against a live database in this pass; no live concurrency test. |
| Security headers | `nosniff`, `DENY` framing, no-referrer, COOP, CORP, permissions policy, restrictive API CSP, no-store, HSTS in production config. | S/T | Headers apply to API responses only; the Vite-served HTML document is outside this middleware. HSTS is unreachable under the current production startup block. |
| Request IDs/logging | Validated request ID or UUID; safe JSON request completion and error logs. | S/T | No centralized log aggregation, alerting, or retention policy. |
| Audit events | Security-event table with event type, method, outcome, reason code. | S/T | Several declared event types are not emitted by current handlers; see Chapter 12. |
| Research integrity | Exact-field validation, UUIDs, timestamp tolerance, duration bounds, experiment ownership, idempotency, CSV prefix defense. | S/T | Attempts are client-reported and cannot be proven to correspond to real auth events. |
| Account maintenance | No delete/disable/password-reset/email-verification routes. | N | This is a product and recovery gap, not a hidden feature. |

### 10.3 Cryptographic parameters

| Purpose | Algorithm/format | Parameters observed | Storage |
|---|---|---|---|
| Password KDF | Argon2id | Memory 19,456 KiB, time 2, parallelism 1, output 32 bytes | Encoded Argon2 string in `users.password_hash` |
| Session token | CSPRNG + base64url | 32 random bytes, 43 characters | SHA-256 hash in `sessions.token_hash` |
| CSRF token | CSPRNG + base64url | 32 random bytes, 43 characters | CSRF cookie plus comparison with header |
| Enrollment token | CSPRNG + base64url | 32 random bytes | SHA-256 hash in grant table |
| WebAuthn challenge | CSPRNG | 32 random bytes per ceremony | Challenge table, single use |
| TOTP secret | CSPRNG + base32 | 20 random bytes; 6 digits; 30-second period; SHA-1 HOTP; ±1 step | AES-256-GCM ciphertext, nonce, tag, key version |
| TOTP encryption | AES-256-GCM | 12-byte nonce, 16-byte authentication tag, 32-byte key | `totp_credentials` columns |
| Recovery code | CSPRNG + base32 | 10 random bytes, 16 base32 characters, displayed in four groups | HMAC-SHA256 with a server pepper; `used_at` for single use |
| Passkey credential | WebAuthn | P-256 keys in tests; algorithm chosen by authenticator in live use | Public key bytes, credential ID, counter, metadata |
| Research CSV | Text escaping | Leading `=`, `+`, `-`, `@`, tab, and carriage return prefixed with apostrophe | Generated response, not stored |

The key versions and pepper are configuration inputs. The test environment has a test-only fallback key path; its values are intentionally not reproduced here.

### 10.4 Security headers on API responses

The Express middleware sets, for API responses:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Resource-Policy: same-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`
- `Cache-Control: no-store`
- `Strict-Transport-Security` only when production configuration is active

The CSP is deliberately API-oriented and does not permit a document to load resources. It is not a CSP for the React HTML page. In development, Vite serves the HTML; in a hypothetical production deployment, the static host would need its own document headers.

### 10.5 WebAuthn policy

| Setting | Value/behavior | Effect |
|---|---|---|
| RP ID | `WEBAUTHN_RP_ID`, default `localhost` | Credentials are scoped to the RP ID. |
| Origin | `WEBAUTHN_ORIGIN`, default `http://localhost:5173` | Verification expects the frontend origin, not the API port. |
| Attestation | `none` | No authenticator attestation trust evaluation. |
| Resident key | Required | Discoverable credentials are requested. |
| User verification | Required | The authenticator must perform user verification. |
| Challenge TTL | 120 seconds by default | Short-lived ceremony state. |
| Enrollment grant TTL | 10 minutes by default | Bounds the emailed link. |
| Credential uniqueness | Unique credential ID | Prevents duplicate credential rows. |
| Counter handling | Regression check; conditional update | Detects some cloned/rolled-back authenticator states. |
| User handle | Optional in assertion; must match if present | Reduces cross-account credential confusion. |
| Attestation policy | None implemented | The server does not validate authenticator provenance. |

Configuration validation requires HTTPS origins in production and checks that the origin host matches the RP ID rules. The default localhost HTTP origin is a development setting.

### 10.6 What the control matrix does not prove

This matrix describes implemented controls. It does not prove:

- that the controls compose without bypasses,
- that the database constraints match the live database,
- that the test suite passes in its current form,
- that a real browser and authenticator interoperate,
- that rate limiting survives a multi-process deployment,
- that the system is production-ready.

Those are separate verification questions addressed in Chapters 13, 15, and 17.

---

## 11. Threat Model

### 11.1 Assets

| Asset | Why it matters | At-rest protection in source |
|---|---|---|
| User password | Grants password-path access; may unlock TOTP management. | Argon2id hash only; no plaintext password storage. |
| Session token | Grants an authenticated session. | SHA-256 hash only in database; raw value in HttpOnly cookie. |
| Passkey private key | Never leaves the authenticator. | Not stored by the server; only the public key and credential metadata are stored. |
| Passkey credential ID/public key | Used to identify and verify assertions. | Stored in `passkey_credentials`. |
| Enrollment token | Bearer capability to start passkey registration. | SHA-256 hash; one-time use; short TTL. |
| TOTP secret | Generates valid second-factor codes. | AES-256-GCM ciphertext plus nonce/tag/key version. |
| Recovery codes | Bypass a lost TOTP device. | HMAC-SHA256 with pepper; single-use timestamps. |
| CSRF token | Proves the browser can read the CSRF cookie. | Cookie plus header; not a long-term secret. |
| Security-event data | Investigation and accountability. | Database records; safe API projection. |
| Research data | Thesis measurements and comparisons. | User-scoped rows; export controls; no proof of real authentication. |
| Account availability | Ability to sign in and recover. | Last-passkey guard; session revocation; no full recovery workflow. |

### 11.2 Actors and capabilities

| Actor | Capabilities assumed |
|---|---|
| Anonymous internet user | Can reach the API if network access is available; can submit registration, login, enrollment-link, and WebAuthn options requests. |
| Credential-stuffing attacker | Has lists of emails/passwords; can automate login attempts. |
| Phishing attacker | Can present a fake login page and relay passwords or TOTP codes in real time. |
| Attacker with a stolen session cookie | Can replay the cookie until expiry or revocation. |
| Cross-site attacker | Can cause a victim browser to send some requests; cannot read same-origin responses without a browser vulnerability. |
| Attacker with email access | Can receive enrollment links and any future email-based recovery. |
| Malicious authenticated user | Can create research experiments/attempts and call authenticated endpoints within their own account. |
| Compromised or cloned authenticator | May produce assertions; counter behavior may reveal cloning. |
| Database insider or backup attacker | Can read database rows and metadata; may also read application configuration in a worse compromise. |
| Network attacker | Can observe or modify traffic if TLS is absent or misconfigured. |
| Researcher/operator | Can read logs and database data according to deployment permissions. |

### 11.3 Trust boundaries and assumptions

- The browser and authenticator are trusted to enforce WebAuthn origin binding and user verification. The server still verifies the signed response.
- The API trusts its own configuration after `loadSecurityConfig` validates it.
- The API trusts Prisma parameterization and database constraints.
- The API trusts the configured reverse proxy only to the extent that `request.ip` is meaningful; `trust proxy` is not configured.
- The API trusts the development Mailpit mailbox only in development. It does not implement production email trust.
- The research client is **not** trusted to report truthful attempt timing or outcomes; the server only validates shape, bounds, ownership, and idempotency.

### 11.4 STRIDE analysis

| STRIDE category | Relevant threats | Implemented controls | Residual risk |
|---|---|---|---|
| **Spoofing** | Password guessing, credential stuffing, passkey assertion forgery, TOTP code guessing. | Argon2id, generic login errors, failure/request limits, WebAuthn signature verification, TOTP window and replay checks, recovery-code hashing. | No distributed rate limit; no breached-password screening; TOTP is phishable; no live authenticator verification. |
| **Tampering** | Modification of request bodies, session records, challenge records, research attempts. | Exact-field validation, session lookup by hashed token, conditional claims, ownership filters, database checks, CSRF for mutations. | A compromised database or application process can tamper with records; no signed audit log. |
| **Repudiation** | User denies performing an action. | Security-event records with event type, method, outcome, reason code. | Some events are not emitted; no external immutable audit sink; event writes are best-effort. |
| **Information disclosure** | Password/session/TOTP secret leakage, account enumeration, cross-user data access. | Hashing/encryption at rest, HttpOnly session cookie, generic errors, user-scoped queries, safe logs, no secret values in API responses except intended enrollment material. | XSS, database compromise, memory compromise, email compromise, or misconfigured logs could disclose data. |
| **Denial of service** | Login flooding, registration flooding, challenge flooding, research write flooding. | Body limit, six request limiters, failure blocks, short challenge TTLs. | Process-local limiters; no limiter on research writes; single Node process; no upstream WAF. |
| **Elevation of privilege** | Accessing another user’s sessions, passkeys, TOTP state, or research data. | Session-derived user ID, ownership filters, composite research foreign key, UUID validation. | A logic flaw in a future route or direct database access could bypass; no role model exists. |

### 11.5 Attack scenarios and residual analysis

#### 11.5.1 Password credential stuffing

An attacker submits known email/password pairs. Controls include the password-login request limiter, per-email and per-IP failure limiters, Argon2id verification, dummy hash verification for unknown accounts, and generic error responses. Residual risk remains because the limiters are in-memory, reset on restart, and are not shared across instances; there is no breached-password check, MFA enforcement for all accounts, or IP reputation service. TOTP reduces risk only for accounts that enabled it and only on the password path.

#### 11.5.2 Password phishing and TOTP relay

A phishing site can collect a password and a TOTP code and relay them quickly. TOTP is not origin-bound. Passkeys are origin-bound by WebAuthn, but a user can still be social-engineered into approving an unexpected ceremony on a legitimate origin. The server enforces user verification and origin, but it cannot detect a deceived user.

#### 11.5.3 Session theft

A stolen session cookie can be replayed until the session expires or is revoked, unless the attacker also has the CSRF token for mutations. The session cookie is HttpOnly, SameSite, and Secure in production configuration; idle and absolute expiries limit the window. There is no device binding, token rotation per request, or anomaly detection. Malware or XSS in the SPA origin can defeat browser cookie protections.

#### 11.5.4 CSRF

The API requires JSON bodies and does not enable CORS. Authenticated mutations require the double-submit CSRF header. Login endpoints do not require CSRF, but a cross-site form cannot normally send `application/json` without a CORS preflight, and the API does not grant CORS. SameSite reduces cross-site cookie sending. Residual risk depends on browser behavior, any future CORS configuration, and XSS. The CSRF cookie is intentionally not HttpOnly, so XSS would expose it.

#### 11.5.5 WebAuthn replay and challenge theft

Challenges are 32 random bytes, stored server-side, time-limited, and consumed with conditional updates. Assertions are verified against the credential public key, expected origin, RP ID, challenge, and user-verification requirement. A stolen ceremony ID alone is insufficient without a valid signature. Residual risks include a compromised authenticator, a cloned authenticator whose counter does not regress, attestation being `none`, and any future bug in challenge-to-response binding. The authentication challenge table is not user-bound before verification; the credential lookup and signature verification provide the binding.

#### 11.5.6 Enrollment-link theft

An enrollment token is a bearer capability delivered by email. It is hashed at rest, single-use, and short-lived. Anyone who can read the email can use it before the legitimate user. In this prototype, email is captured by Mailpit; Mailpit is not a hardened production mail system. There is no additional proof of email ownership beyond receiving the message.

#### 11.5.7 TOTP secret and recovery-code compromise

TOTP secrets are encrypted with AES-256-GCM. An attacker with database read access but not the encryption key cannot directly recover secrets, assuming the key is stored outside the database and the nonce/tag handling is correct. An attacker with both database and key access can decrypt them. Recovery codes are HMAC-protected with a separate pepper and are single-use. If the pepper and database are both compromised, recovery codes can be brute-forced offline, though their 80-bit random space makes exhaustive search impractical.

#### 11.5.8 Account enumeration

Registration and enrollment-link endpoints return generic acceptance messages. Login uses a generic invalid-credentials response and a dummy hash for unknown users. Residual enumeration can arise from timing differences, rate-limit behavior, email delivery side channels, or future response changes. The reviewed source does not claim formal constant-time behavior.

#### 11.5.9 Denial of service

The body limit and request limiters reduce some abuse. There is no limiter on health, logout, GET endpoints, or research writes; research writes require authentication and CSRF, so an anonymous attacker cannot use them without an account. The API is a single process in development, and the rate limiters are not distributed. A network-level attacker could still exhaust connections or CPU. The static `/api/health` route does not check the database, so it can report healthy while the database is unavailable.

#### 11.5.10 Research-data fabrication

An authenticated user can create an experiment and submit attempts with arbitrary `startedAt`, `completedAt`, `durationMs`, outcome, and category, subject to schema and timing bounds and experiment ownership. The server does not receive a signed authentication transcript or link the attempt to a session/security event. A malicious or careless participant can therefore fabricate plausible research data. The dashboard should be treated as a client-reported measurement tool, not a tamper-evident audit of authentication performance.

#### 11.5.11 SQL injection

Application queries use Prisma’s query builder or Prisma tagged-template raw SQL with parameter binding. The reviewed raw SQL uses `${...}` parameters inside tagged templates, not string concatenation. Residual risk depends on future raw SQL changes and database permissions. No dynamic SQL construction from user input was found in the reviewed files.

#### 11.5.12 Cross-site scripting

The API returns JSON, and the reviewed React pages render data as React text. No `dangerouslySetInnerHTML` or `innerHTML` use was found in `src/` or `server/`. The API CSP is `default-src 'none'`, which is appropriate for JSON but is not applied to the Vite-served HTML document. The HTML document’s CSP and other headers depend on the development server or a future production host and were not verified here. Third-party dependency compromise is outside this source review.

#### 11.5.13 Database and backup compromise

Passwords are Argon2id-hashed, session/enrollment tokens are SHA-256-hashed, TOTP secrets are encrypted, and recovery codes are HMAC-protected. An attacker with database access can still read emails, account metadata, security events, research data, credential public keys, and ciphertexts. There is no field-level encryption for email or research data, no database TLS configuration in the repository, no backup encryption configuration, and no key-rotation procedure beyond a `key_version` column.

#### 11.5.14 Lost authenticator or lost TOTP device

- **Lost passkey:** another active passkey can be used. If it is the only passkey, the UI/server guard prevents revoking it, but there is no self-service passkey recovery flow other than requesting a new enrollment link through email. If email is unavailable, there is no recovery.
- **Lost TOTP device:** recovery codes are the intended fallback. If they are also lost, no password-reset or support recovery flow exists in the reviewed source.
- **Lost password:** no password-reset flow exists.
- **Lost email access:** no email-change or account-recovery flow exists.

These are product-completeness and availability risks, not claims that the implemented cryptographic controls are broken.

### 11.6 Risk summary

Severity is assigned for the **prototype as reviewed**, with a separate note for production relevance. It is not a formal CVSS assessment.

| ID | Risk | Severity in prototype | Production relevance | Evidence |
|---|---|---|---|---|
| R-01 | Production API cannot start because the only mailer is development-only. | High for production | Blocking | S |
| R-02 | No production email, email verification, password reset, email change, or account recovery. | High | Blocking for real users | N |
| R-03 | No account deletion or disable API despite schema fields. | Medium | High for privacy/operations | N |
| R-04 | Research attempts are client-reported and not linked to real auth events. | Medium for research validity | High if used as audit data | S |
| R-05 | Rate limiting is process-local and absent on some surfaces. | Medium | High under horizontal scaling | S |
| R-06 | Passkey attestation policy is `none`. | Medium | Medium/High depending on threat model | S |
| R-07 | TOTP is phishable and not origin-bound. | Medium | Medium | S |
| R-08 | No live database concurrency or real-authenticator verification in this pass. | Medium (verification gap) | High before deployment | U |
| R-09 | API health endpoint is static and does not check the database. | Low | Medium for orchestration | S |
| R-10 | No session/row cleanup jobs; expired rows accumulate. | Low | Medium operationally | S |
| R-11 | Some declared security events are never emitted. | Low/Medium | Medium for audit completeness | S |
| R-12 | CSRF cookie is JavaScript-readable by design. | Low | Low, conditional on XSS | S |
| R-13 | No CORS/reverse-proxy/TLS configuration. | Low in localhost dev | Blocking for production | N |
| R-14 | No monitoring, alerting, backups, or restore procedure. | Low in prototype | Blocking for production | N |
| R-15 | Last-passkey guard blocks revoking the sole passkey even when a password exists. | Low usability | Low/Medium recovery | S |
| R-16 | TOTP challenge/session creation are separate transactions. | Low | Low/Medium availability | S |
| R-17 | Security documentation contains stale claims and a test-count mismatch. | Medium (documentation integrity) | Medium | S |

### 11.7 Out of scope for this threat model

- Physical attacks on the server or user device.
- Supply-chain compromise of npm dependencies.
- Browser zero-days or authenticator firmware compromise.
- Insider access to the application encryption keys.
- Social engineering beyond the authentication ceremony itself.
- Regulatory compliance certification (GDPR, HIPAA, SOC 2, etc.).
- Production network architecture, WAF, DDoS mitigation, and disaster recovery.

---

## 12. Error Handling and Logging

### 12.1 Error envelope

All mapped API errors use a JSON envelope:

```json
{
  "error": {
    "code": "ERROR_CODE",
    "message": "Human-readable message",
    "requestId": "request identifier"
  }
}
```

The error handler:

- preserves an `HttpError` status code, code, and message;
- maps JSON parse failures (`entity.parse.failed`) to `400 INVALID_JSON`;
- maps oversized bodies (`entity.too.large`) to `413 PAYLOAD_TOO_LARGE`;
- maps unexpected errors to `500 INTERNAL_ERROR` with the generic message `Internal server error`;
- logs only the event name, request ID, code, and status for the error path;
- does not include stack traces or raw database errors in the response body.

`requestId` comes from a validated `X-Request-Id` header when it matches `[A-Za-z0-9_-]{8,64}`; otherwise a UUID is generated.

**Evidence:** S.

### 12.2 Error classes and status codes

| Status | Code | Meaning/typical use |
|---:|---|---|
| 400 | `VALIDATION_ERROR` | Invalid request shape or value. |
| 400 | `WEAK_PASSWORD` | Password outside 12–128 or contains control characters. |
| 400 | `INVALID_ENROLLMENT_GRANT` | Enrollment link invalid, consumed, or expired. |
| 400 | `INVALID_REGISTRATION_CHALLENGE` | Passkey registration ceremony invalid or expired. |
| 400 | `INVALID_REGISTRATION_RESPONSE` | Passkey registration response rejected. |
| 400 | `INVALID_AUTHENTICATION_CHALLENGE` | Passkey authentication ceremony invalid or expired. |
| 400 | `INVALID_CURRENT_PASSWORD` | Password change/management password check failed. |
| 400 | `TOTP_ENROLLMENT_EXPIRED` | Pending TOTP enrollment expired. |
| 400 | `INVALID_TOTP_CODE` | Submitted TOTP code or format is invalid. |
| 400 | `INVALID_JSON` | JSON parser failure. |
| 401 | `UNAUTHORIZED` | No valid session where one is required. |
| 401 | `INVALID_CREDENTIALS` | Password login failed. |
| 401 | `INVALID_TOTP_CHALLENGE` | TOTP challenge missing, consumed, or expired. |
| 401 | `AUTHENTICATION_FAILED` | Passkey authentication failed. |
| 403 | `CSRF_REJECTED` | CSRF cookie/header mismatch or missing. |
| 404 | `NOT_FOUND` | Resource or route not found. |
| 409 | `EMAIL_ALREADY_REGISTERED` | Declared error class; the current password-registration flow maps duplicate email to generic acceptance instead of using this as a distinct response. |
| 409 | `LAST_CREDENTIAL` | Refusing to revoke the last active passkey. |
| 409 | `PASSWORD_NOT_SET` | TOTP operation on a passkey-only account. |
| 409 | `PASSWORD_CHANGE_CONFLICT` | Optimistic password update conflict. |
| 409 | `TOTP_ALREADY_ENABLED` | TOTP is already enabled. |
| 409 | `TOTP_NOT_ENABLED` | TOTP is not enabled for the account. |
| 409 | `TOTP_NOT_PENDING` | No pending TOTP enrollment. |
| 409 | `CREDENTIAL_ALREADY_REGISTERED` | Passkey credential already exists. |
| 413 | `PAYLOAD_TOO_LARGE` | Body exceeds the configured limit. |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | Body present without `application/json`. |
| 429 | `RATE_LIMITED` | Request limiter exceeded. |
| 429 | `AUTH_RATE_LIMITED` | Password/TOTP failure limiter blocked the attempt. |
| 429 | `TOTP_RATE_LIMITED` | TOTP verification rate limit. |
| 503 | `DATABASE_UNAVAILABLE` | Database/service failure mapped to a safe retryable error. |
| 503 | `TOTP_UNAVAILABLE` | TOTP service failure. |
| 500 | `INTERNAL_ERROR` | Unexpected server error. |

The `EMAIL_ALREADY_REGISTERED` class is present in `server/security/errors.js`. Its presence is not proof that the current registration endpoint emits a distinct `409`; the inspected password-registration handler uses the generic acceptance path for duplicate email.

**Evidence:** S/T.

### 12.3 Handler error patterns

- Handlers catch database/service errors and map them to `DatabaseUnavailableError`, `TotpServiceUnavailableError`, or a domain-specific error.
- Domain errors are instances of `HttpError`, so the shared handler preserves their status and code.
- Unexpected non-HTTP errors become `INTERNAL_ERROR` and do not expose internal details.
- Authentication failures use generic messages where enumeration is a concern.
- Some failure paths intentionally write a security event before returning the error.
- Some event writes use the best-effort `recordSecurityEvent` helper, which logs `security_event_write_failed` if the audit insert fails and does not fail the main request.

**Evidence:** S.

### 12.4 Request logging

The safe request logger emits a JSON object containing:

- `event: "request_complete"`,
- `requestId`,
- `method`,
- `route`,
- `status`,
- `durationMs`.

The reviewed logger does not include request bodies, cookies, authorization headers, passwords, session tokens, TOTP secrets, recovery codes, or query secrets. The exact `route` value depends on the Express route metadata; the document does not claim that every path parameter is excluded from all possible logging configurations.

**Evidence:** S.

### 12.5 Security-event logging

`security_events` stores event type, optional user/session IDs, auth method, outcome, reason code, and timestamp. The API exposes a user-scoped, paginated event list with descriptions and safe fields.

Event types that current server code was observed to emit:

- `USER_REGISTERED`
- `LOGIN_SUCCEEDED`
- `LOGIN_FAILED`
- `LOGOUT_SUCCEEDED`
- `SESSION_REVOKED`
- `PASSWORD_CHANGED`
- `TOTP_ENROLLMENT_STARTED`
- `TOTP_ENABLED`
- `TOTP_DISABLED`
- `TOTP_VERIFICATION_SUCCEEDED`
- `TOTP_VERIFICATION_FAILED`
- `RECOVERY_CODE_USED`
- `RECOVERY_CODES_REGENERATED`
- `PASSKEY_REGISTRATION_STARTED`
- `PASSKEY_REGISTERED`
- `PASSKEY_REGISTRATION_FAILED`
- `PASSKEY_AUTHENTICATION_FAILED`
- `PASSKEY_REVOKED`
- `PASSKEY_COUNTER_ANOMALY`
- `AUTH_RATE_LIMITED`
- `CSRF_REJECTED`

Event types declared in the enum/UI but not observed as emitted by current handlers:

- `USER_DISABLED`
- `USER_DELETED`
- `SESSION_EXPIRED`
- `SESSION_ROTATED`

The absence of these emissions is consistent with the absence of account-disable/delete routes and session-rotation/expiry jobs. UI labels and enum values alone are not evidence that the events occur.

**Evidence:** S. This list is based on source search at the inspected snapshot; it is not a live audit of a database.

### 12.6 Logging and audit gaps

- No centralized log aggregation, alerting, retention, or tamper-evident audit sink is configured.
- No metrics/health dashboard beyond the static API health endpoint and the frontend status pill.
- Security-event writes are best-effort; a failed audit insert does not necessarily fail the user action.
- Security events do not store the request ID in the event row; the best-effort helper uses the request ID only in fallback error logs.
- No request-body or authentication-attempt correlation is provided to researchers.
- Expired sessions and expired challenges are not cleaned up by a scheduled job.
- The static `/api/health` response does not test database connectivity. `server/db/check-connection.js` provides a separate diagnostic but is not called by the health route.
- No rate-limit or lockout telemetry is persisted beyond the in-memory counters and security events that handlers choose to write.

**Evidence:** S/N.

---

## 13. Testing and Verification

### 13.1 Test inventory

The repository contains **16 test files** and **176 `test(...)` cases**, counted by source search during this pass. The test runner is `node:test` via `node --test tests`.

| Test file | Cases | Main area |
|---|---:|---|
| `auth-me.test.js` | 8 | Current-account response and authentication state. |
| `credentials.test.js` | 11 | Passkey list, rename, revoke, last-credential behavior. |
| `localization.test.js` | 4 | Localization/English validation checks. |
| `passkey-authentication.test.js` | 8 | Passkey login options/verification and failure paths. |
| `passkey-configuration.test.js` | 6 | WebAuthn configuration validation. |
| `passkey-enrollment.test.js` | 11 | Enrollment-link and registration-option flow. |
| `passkey-registration-verification.test.js` | 18 | Registration verification, origin/RP/challenge checks, replay/reuse. |
| `password-auth.test.js` | 11 | Password registration, login, change, and failure behavior. |
| `rate-limit.test.js` | 8 | Request and failure limiter behavior. |
| `registration.test.js` | 21 | Account registration and generic response behavior. |
| `research.test.js` | 17 | Research validation, metrics, export, ownership, idempotency. |
| `security-events.test.js` | 5 | Event listing and filtering. |
| `security-foundation.test.js` | 20 | Headers, request IDs, config, error handling, foundation behavior. |
| `session-management.test.js` | 11 | Session list, revoke, revoke-others, logout. |
| `totp-auth.test.js` | 10 | TOTP enrollment, verification, recovery, management. |
| `totp-crypto.test.js` | 7 | TOTP/secret/recovery cryptography. |
| **Total** | **176** | |

This count is from the current working tree. Older project documentation records a prior `177/177` result. The discrepancy is real in the inspected files and is not resolved by this documentation pass. A test-count change can reflect added/removed/renamed cases; it must not be reported as a current pass result without executing the suite.

### 13.2 Test architecture

`tests/helpers/passkey-app.js` builds the Express app with:

- a **stateful mocked Prisma client**,
- a mocked mailer,
- real `@simplewebauthn/server` registration and authentication verification functions,
- a raw-SQL mock that implements grant/challenge claims and user locking,
- a capture logger,
- an HTTP server on a random localhost port.

`tests/helpers/webauthn-fixture.js` generates:

- real P-256 key pairs,
- CBOR COSE public keys,
- authenticator data,
- `none` attestation,
- client data JSON,
- signatures for synthetic authenticators.

This is meaningful cryptographic testing of the server verification path, but it is **not** a real browser or hardware authenticator.

### 13.3 What the tests can and cannot establish

| Claim | Test evidence status |
|---|---|
| Route handlers reject malformed bodies and wrong properties. | T (defined, not executed this pass) |
| CSRF and session middleware behavior is exercised. | T |
| WebAuthn verification rejects wrong origin, wrong RP, wrong challenge, reused challenges, bad signatures, and counter anomalies. | T, using synthetic fixtures |
| TOTP generation/encryption/recovery-code logic is exercised. | T |
| Research validation, metrics, CSV escaping, and ownership are exercised. | T |
| Live PostgreSQL transactions, row locks, and concurrency behave correctly. | U — the suite uses a mocked Prisma client; no live concurrency proof |
| A real browser can complete WebAuthn registration/login. | U — fixtures are synthetic |
| Windows Hello or another platform authenticator works. | U — project documentation explicitly says manual Windows Hello testing was not claimed as passed |
| The current suite passes in this working tree. | U — not executed in this pass |
| Frontend rendering and accessibility are correct. | U — no frontend unit/E2E suite was found |
| Production deployment works. | U — production startup is blocked by the development mailer |

### 13.4 Commands and current execution status

| Command | Purpose | Executed in this pass? |
|---|---|---|
| `npm test` | Run `node --test tests`. | **No** |
| `npm run typecheck` | Type-check the project. | **No** |
| `npm run build` | Type-check and build the frontend. | **No** |
| `npm run db:deploy` | Apply migrations. | **No** (would modify a database) |
| `npm run db:check` | Read-only connection/table diagnostic. | **No** |
| `npm run dev:server` | Start the API. | **No** |
| `npm run dev` | Start Vite. | **No** |

The only commands run for this document were read-only repository inspection commands (file reads, searches, and counts). No test, build, server, migration, or database command was run.

### 13.5 Manual and live verification status

| Verification | Status | Notes |
|---|---|---|
| Automated suite executed in this pass | **Not performed** | 176 cases defined; no result is claimed. |
| Live PostgreSQL migration/apply check | **Not performed** | Migrations were read, not applied. |
| Live PostgreSQL concurrency/row-lock test | **Not performed** | Tests use a mock. |
| Real browser SPA flow | **Not performed** | No browser session was started. |
| Real platform authenticator / Windows Hello | **Not performed** | Older docs state this remains required and was not claimed as passed. |
| Mailpit delivery inspection | **Not performed** | Diagnostic scripts exist; they were not run. |
| Production startup | **Not performed / expected to fail** | `createDevelopmentMailer` throws outside development. |
| Accessibility audit | **Not performed** | No audit tooling was run. |

### 13.6 Documentation drift

The existing `docs/SECURITY_EVALUATION.md` is a historical evaluation, not a live status report. Several claims conflict with the current source:

- It describes a distinct duplicate-email `409`; the current password-registration handler returns a generic acceptance path.
- It describes sessions surviving passkey revocation/TOTP disable; current handlers revoke other sessions in those flows.
- It describes no passkey rate limiting; the current route table has passkey ceremony limiters.
- It records a 177/177 test result; the current tree contains 176 defined cases.
- It states that manual Windows Hello verification was not performed and was not claimed as passed; this remains consistent and should be preserved.

`docs/SECURITY_REMEDIATION.md` contains design proposals. It is not evidence that those proposals were applied. The current schema and source must be used to determine what exists.

---

## 14. Deployment and Configuration

### 14.1 Development topology

| Component | Address | Notes |
|---|---|---|
| Vite | `0.0.0.0:5173` by default | The `dev` script binds all interfaces. |
| Express API | `127.0.0.1:3000` | Hardcoded in `server/index.js`. |
| PostgreSQL | `127.0.0.1:5433` | Docker Compose port mapping; container PostgreSQL normally listens on 5432. |
| Mailpit SMTP | `127.0.0.1:1025` | Development mail capture. |
| Mailpit UI | `127.0.0.1:8025` | Development mailbox inspection. |

The browser loads the SPA from Vite and calls `/api`; Vite proxies those requests to `127.0.0.1:3000`. This keeps the browser’s origin as the Vite origin in development, which matches the default `WEBAUTHN_ORIGIN=http://localhost:5173`.

### 14.2 Configuration validation

`server/security/config.js` validates and freezes configuration. Key behaviors:

- `NODE_ENV` must be `development`, `test`, or `production`; default is `development`.
- Cookie name and SameSite values are validated.
- `SameSite=None` is rejected outside production.
- Session maximum age is bounded (60,000 ms to 86,400,000 ms); default 28,800,000 ms.
- Request body limit is bounded (1,024 to 1,048,576 bytes); default 16,384 bytes.
- WebAuthn RP ID labels and origin protocol/host alignment are checked.
- Production WebAuthn origins must be HTTPS.
- Enrollment/challenge/TOTP TTLs and attempt counts are range-checked.
- SMTP host is loopback-only in the development mailer configuration.
- TOTP encryption keys must have the expected encoded length/format outside test.
- Test-only fallback key material is hardcoded for `NODE_ENV=test`; its values are not reproduced here.

The `.env.example` file leaves `TOTP_ENCRYPTION_KEY` and `TOTP_RECOVERY_PEPPER` empty. A developer who tries to start the application with those empty values and a non-test environment should expect configuration failure until valid keys are supplied. This is a configuration prerequisite, not a runtime-default secret.

**Evidence:** S. No configuration values were changed or printed.

### 14.3 Environment variables

The following names are supported by the reviewed configuration and compose template. Values are intentionally omitted.

| Variable group | Names | Purpose |
|---|---|---|
| Runtime | `NODE_ENV` | Selects development/test/production behavior. |
| Database | `DATABASE_URL`, `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | Prisma connection and local container initialization. |
| WebAuthn | `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME`, `WEBAUTHN_ORIGIN`, `WEBAUTHN_CHALLENGE_TTL_MS`, `WEBAUTHN_ENROLLMENT_GRANT_TTL_MS` | RP identity, expected origin, and ceremony lifetimes. |
| Mail | `MAILPIT_SMTP_HOST`, `MAILPIT_SMTP_PORT`, `MAILPIT_FROM_EMAIL` | Development Mailpit delivery. |
| TOTP | `TOTP_ENCRYPTION_KEY`, `TOTP_ENCRYPTION_KEY_VERSION`, `TOTP_RECOVERY_PEPPER`, `TOTP_CHALLENGE_TTL_MS`, `TOTP_ENROLLMENT_TTL_MS`, `TOTP_MAX_VERIFICATION_ATTEMPTS`, `TOTP_RECOVERY_CODE_COUNT` | TOTP cryptography, lifetimes, attempt cap, code count. |
| Session/cookie | `SESSION_COOKIE_NAME`, `SESSION_COOKIE_SAME_SITE`, `SESSION_COOKIE_MAX_AGE_MS` | Cookie identity and lifetime. Not all are present in `.env.example`; the configuration supports them. |
| Request body | `REQUEST_BODY_LIMIT_BYTES` | JSON body-size limit. Not present in `.env.example`; the configuration supports it. |

### 14.4 Startup and migration procedure as documented by scripts

The repository does not contain a README. The scripts imply this development sequence:

1. Install dependencies with npm.
2. Start PostgreSQL and Mailpit with Docker Compose.
3. Provide a local `.env` including database connection, WebAuthn values, and TOTP keys/pepper.
4. Generate the Prisma client if needed: `npm run db:generate`.
5. Apply committed migrations: `npm run db:deploy`.
6. Start the API: `npm run dev:server`.
7. Start Vite: `npm run dev`.

These steps were **not executed** in this documentation pass. The sequence is inferred from `package.json`, `docker-compose.yml`, `prisma.config.ts`, and the source. It is not a claim that a fresh environment succeeds without additional setup.

### 14.5 Production blockers and missing deployment components

| Blocker | Evidence | Consequence |
|---|---|---|
| Development-only mailer | `createDevelopmentMailer` throws unless development. | `server/index.js` cannot start under production configuration. |
| No production email transport | Only Mailpit-oriented SMTP code exists. | Enrollment links cannot be delivered to real users. |
| No SPA static serving by Express | Express defines only API routes. | A separate static host or reverse proxy is required but not configured. |
| No TLS/reverse proxy | No configuration or container for one. | Secure cookies/HSTS/HTTPS WebAuthn origins cannot be provided by this repo alone. |
| No CORS | API has no CORS middleware. | A separately hosted SPA origin would need a proxy or CORS design. |
| No distributed rate limiting | Process-local `Map` state. | Multiple API instances would not share limits. |
| No session/challenge cleanup job | No scheduler/worker. | Expired rows accumulate. |
| No backups/restore | No configuration or scripts. | Data durability is not addressed. |
| No monitoring/alerting | Only logs and a static health route. | Operational failures may be invisible. |
| No account recovery/verification | No routes or email tokens. | Real users can be permanently locked out. |
| TOTP key management | Key/version/pepper are configuration, no rotation procedure. | Rotation and compromise response are manual/undefined. |
| Static health check | `/api/health` returns `ok` without a DB probe. | Orchestrators may consider the API healthy while the database is unavailable. |
| No graceful shutdown | No signal handlers. | In-flight requests and connections may be dropped on restart. |
| No process manager/container for API | Only Vite/Postgres/Mailpit are configured. | Running the API is a manual local process. |

### 14.6 Network and data-protection considerations

- The API and Docker services are loopback-bound in the reviewed configuration. Vite binds `0.0.0.0`, so the development UI may be reachable from the local network; the API is reached through Vite’s proxy.
- PostgreSQL and Mailpit are published only on loopback, but they have no application-level TLS in the reviewed compose configuration.
- Mailpit has no authentication and is a development tool. It must not be exposed as a production mail service.
- Database credentials, TOTP keys, and the recovery pepper are environment secrets. The repository ignores `.env` and key-like files, but secret handling in a real deployment would require a secret manager, access control, rotation, and audit.
- The session cookie is Secure only in production configuration. Because production startup is blocked, this document does not claim that a working production cookie configuration has been exercised.
- Security headers and HSTS are configured in code, but the React HTML document’s headers are not provided by Express in development.

### 14.7 Health and diagnostics

- `GET /api/health` returns `{ status: "ok" }` unconditionally. It does not query PostgreSQL.
- `server/db/check-connection.js` is a separate read-only diagnostic that checks expected tables and `SELECT 1`. It is invoked by `npm run db:check` with the local `.env`.
- `check-grants.mjs` lists recent enrollment grants with user email for diagnostics.
- `test-mailpit.mjs` sends a diagnostic SMTP message to Mailpit.
- These diagnostics are not authentication checks and do not prove production readiness.

**Evidence:** S/N. None of the diagnostics were executed in this pass.

---

## 15. Implemented vs Missing Features

### 15.1 Implemented in source

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Password registration | Implemented | S/T | Argon2id; generic duplicate-email acceptance; no email verification. |
| Password login | Implemented | S/T | Dummy hash for unknown users; failure limiters; session issuance. |
| Password change | Implemented | S/T | Current-password check; optimistic update; revokes other sessions. |
| TOTP enrollment | Implemented | S/T | Password-gated; AES-256-GCM secret; QR/otpauth provisioning. |
| TOTP confirmation | Implemented | S/T | Six-digit verification; recovery-code generation. |
| TOTP login verification | Implemented | S/T | TOTP and recovery codes; replay prevention; attempt limits. |
| TOTP disable | Implemented | S/T | Password + code + explicit confirmation; revokes other sessions. |
| Recovery-code regeneration | Implemented | S/T | Password + current code; one-time display of new codes. |
| TOTP status | Implemented | S/T | Enabled/pending/confirmed/pending expiry/recovery count. |
| Passkey account creation by email | Implemented | S/T | Creates user record only; generic response. |
| Passkey enrollment link | Implemented | S/T | 32-byte token; hash at rest; 10-minute default TTL; Mailpit delivery. |
| Passkey registration options/verify | Implemented | S/T | Challenge, RP/origin, UV, resident key, `none` attestation. |
| Passkey login options/verify | Implemented | S/T | Discoverable credentials; signature, userHandle, and counter checks. |
| Session creation/validation | Implemented | S/T | Random opaque token; hash at rest; idle and absolute expiry. |
| Session listing/revocation | Implemented | S/T | Current marker; revoke one; revoke others. |
| Logout | Implemented | S/T | Idempotent `204`; revokes current session when valid. |
| Passkey listing | Implemented | S/T | Includes revoked records. |
| Passkey rename | Implemented | S/T | Exact name, 100 characters maximum. |
| Passkey revoke | Implemented | S/T | Last-active-passkey guard; revokes other sessions. |
| Security-event listing | Implemented | S/T | User-scoped, paginated, allowlisted event types. |
| Security headers | Implemented | S/T | API responses. |
| Request IDs and safe logging | Implemented | S/T | Validated header or UUID; safe JSON logs. |
| CSRF protection | Implemented | S/T | Double-submit cookie/header; timing-safe comparison. |
| Request rate limiting | Implemented | S/T | Six process-local limiters. |
| Password/TOTP failure limiting | Implemented | S/T | In-memory per-email/user and per-IP failures. |
| Research experiment creation | Implemented | S/T | Exact fields; user-scoped. |
| Research attempt recording | Implemented | S/T | Validation, bounds, idempotency; no real-auth linkage. |
| Research summary/list/CSV | Implemented | S/T | Metrics, filters, pagination, formula-injection defense. |
| Responsive English UI | Implemented | S | Eight pages, theme, local fonts, English validation. |
| Dark/light theme | Implemented | S | `localStorage` and system preference. |
| Database constraints and indexes | Implemented | S | Create-only migration history; live apply not verified here. |

### 15.2 Partial, conditional, or limited

| Area | What exists | Limitation | Evidence |
|---|---|---|---|
| Email validation | Syntax and normalization | No ownership proof, verification email, or email-change flow. | S/N |
| Account enumeration resistance | Generic responses and dummy hash | No formal constant-time proof; side channels remain possible. | S |
| Passkey recovery | Resend enrollment link by email | Email is Mailpit-only; no alternate recovery. | S/N |
| TOTP recovery | Single-use recovery codes | No recovery if both TOTP device and codes are lost. | S/N |
| Rate limiting | Request and failure limiters | Process-local; reset on restart; not shared; some routes unthrottled. | S |
| Audit logging | Security-event table | Some enum events never emitted; best-effort writes; no external sink. | S |
| WebAuthn trust | Signature/origin/RP/UV verification | Attestation `none`; no authenticator provenance policy. | S |
| Session security | HttpOnly/SameSite/Secure-in-prod, idle/absolute expiry | No device binding, per-request rotation, or cleanup job. | S |
| Account status | `ACTIVE`/`DISABLED`, `deleted_at` modeled | No route to disable or delete an account. | S/N |
| TOTP key lifecycle | Key version stored | No rotation or re-encryption procedure. | S/N |
| Production email | Development mailer only | No production transport. | S/N |
| Health checking | Static `/api/health` | Does not check database or dependencies. | S |
| Research integrity | User-scoped, validated, idempotent | Client can fabricate plausible attempts; no real-auth linkage. | S |
| Frontend verification | API parsers and UI states | No frontend test suite or E2E run in this pass. | S/U |

### 15.3 Not implemented

The following are **not implemented** in the reviewed source:

- Email ownership verification.
- Password reset / forgot-password.
- Email address change.
- Account deletion.
- Account disable endpoint or admin operation.
- Administrative user management or roles.
- Production email delivery.
- Production static hosting or reverse-proxy configuration.
- TLS termination in the repository.
- CORS configuration.
- Distributed/shared rate limiting.
- Persistent account lockout.
- Session/token cleanup jobs.
- TOTP encryption-key rotation procedure.
- WebAuthn attestation trust policy.
- Passkey recovery without email.
- TOTP recovery when both the device and recovery codes are lost.
- TOTP for passkey-only accounts.
- Server-verified linkage between research attempts and authentication events.
- Request rate limits on research write endpoints.
- Rate limits on health, logout, and GET APIs.
- Session metadata such as device, user agent, or IP.
- Session rotation event emission.
- Emitted `USER_DISABLED`, `USER_DELETED`, `SESSION_EXPIRED`, or `SESSION_ROTATED` events.
- Monitoring, alerting, log aggregation, backups, or restore procedures.
- A README with setup/run instructions.
- End-to-end browser tests or real-authenticator tests in the repository.
- A production-ready deployment manifest for the Node API.

### 15.4 Features that must not be inferred from the UI

The presence of a UI element does not prove a backend control exists. In particular:

- The dashboard and settings pages display account security state, but there is no account-deletion button or route.
- The TOTP panel explains passkey-only limitations; it does not create a TOTP factor for passkey-only accounts.
- The research dashboard displays comparison charts; the underlying attempts are client-reported.
- The Mailpit callout is a development convenience, not production email verification.
- The security-events page can label enum values that current handlers never emit; labels are not evidence of events.
- The “health” pill reflects `GET /api/health`, which is a static `ok` response, not a database health check.

---

## 16. Complete Data Flows

The nine sequence diagrams below are derived from the reviewed source. They show intended request/response and storage flow. They do **not** claim that the flows were executed against a live browser, authenticator, Mailpit instance, or PostgreSQL database in this pass.

### 16.1 Password registration

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Express API
    participant P as Prisma
    participant DB as PostgreSQL

    B->>A: POST /api/auth/password/register with email and password
    A->>A: Apply registration request limiter
    A->>A: Validate exact body, email syntax, password policy
    A->>A: Hash password with Argon2id
    A->>P: Open transaction
    P->>DB: Insert user
    P->>DB: Insert USER_REGISTERED security event
    P-->>A: Commit or unique-constraint failure
    alt New account
        A-->>B: 202 generic acceptance
    else Duplicate email
        A-->>B: 202 generic acceptance
    end
    Note over A,B: No session is created and no verification email is sent
```

### 16.2 Password-only login

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Express API
    participant P as Prisma
    participant DB as PostgreSQL

    B->>A: POST /api/auth/password/login with email and password
    A->>A: Request limiter and failure limiter checks
    A->>P: Look up user by normalized email
    P->>DB: SELECT user
    DB-->>P: User row or none
    A->>A: Verify Argon2id hash or dummy hash
    alt Invalid credentials
        A->>P: Insert LOGIN_FAILED event
        A-->>B: 401 generic invalid credentials
    else TOTP enabled
        A->>P: Create TOTP login challenge
        A-->>B: 200 totp-required plus csrfToken
    else Password valid and TOTP not enabled
        A->>P: Lock user and create session
        P->>DB: Insert session and LOGIN_SUCCEEDED event
        A-->>B: 200 authenticated with PASSWORD plus cookies
    end
```

### 16.3 Password + TOTP login

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Express API
    participant P as Prisma
    participant DB as PostgreSQL

    B->>A: POST /api/auth/password/login
    A->>P: Verify password and create TOTP challenge
    P->>DB: Insert hashed challenge token
    A-->>B: totp-required plus challenge cookie and CSRF data
    B->>A: GET /api/auth/csrf
    A-->>B: csrfToken and CSRF cookie
    B->>A: POST /api/auth/password/totp/verify with code and X-CSRF-Token
    A->>A: Check CSRF, challenge cookie, eligibility, limits
    A->>P: Load challenge and TOTP credential
    P->>DB: SELECT challenge and encrypted TOTP secret
    alt TOTP code valid and not replayed
        A->>P: Advance lastUsedStep and consume challenge
        P->>DB: Update TOTP credential, update challenge, insert success event
        A->>P: Create session with PASSWORD_TOTP
        P->>DB: Insert session and LOGIN_SUCCEEDED event
        A-->>B: 200 authenticated plus session and CSRF cookies
    else Recovery code valid and unused
        A->>P: Mark recovery code used and consume challenge
        P->>DB: Update recovery code, update challenge, insert recovery event
        A->>P: Create session with PASSWORD_TOTP
        P->>DB: Insert session and LOGIN_SUCCEEDED event
        A-->>B: 200 authenticated plus session and CSRF cookies
    else Invalid or expired
        A->>P: Increment failure count or reject challenge
        A-->>B: 400 or 401 or 429
    end
```

### 16.4 TOTP enrollment and confirmation

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Express API
    participant P as Prisma
    participant DB as PostgreSQL
    participant U as User authenticator

    B->>A: GET /api/auth/totp/status
    A-->>B: enabled, pending, expiry, and recovery count
    B->>A: POST /api/auth/totp/enroll with currentPassword
    A->>A: Require session and CSRF, verify password
    A->>A: Generate 20-byte secret and encrypt with AES-256-GCM
    A->>P: Upsert pending TOTP credential
    P->>DB: Store ciphertext, nonce, tag, key version, pending expiry
    A-->>B: secret, otpauth URI, QR data URL, expiry
    B->>U: User adds account to authenticator
    U-->>B: Six-digit code
    B->>A: POST /api/auth/totp/confirm with code and CSRF
    A->>P: Verify pending credential and code
    P->>DB: Enable credential, set confirmedAt, replace recovery codes
    P->>DB: Insert TOTP_ENABLED event
    A-->>B: enabled status and one-time recovery codes
```

### 16.5 Passkey enrollment link and registration

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Express API
    participant P as Prisma
    participant DB as PostgreSQL
    participant M as Mailpit
    participant W as WebAuthn authenticator

    B->>A: POST /api/auth/passkey/enrollment-links with email
    A->>P: Find eligible user
    A->>A: Generate 32-byte token and SHA-256 hash
    A->>P: Store grant with expiry
    P->>DB: Insert passkey_enrollment_grants
    A->>M: Send enrollment link email
    A-->>B: 202 generic acceptance
    B->>B: User opens /register-passkey link and reads fragment token
    B->>A: POST /api/auth/passkey/registration/options with enrollmentToken
    A->>P: Validate and atomically claim grant
    P->>DB: Set grant consumed_at and insert registration challenge
    A-->>B: ceremonyId and WebAuthn options
    B->>W: navigator.credentials.create
    W-->>B: Registration response
    B->>A: POST /api/auth/passkey/registration/verify
    A->>P: Atomically claim challenge and load user
    A->>A: Verify challenge, origin, RP ID, UV, and response
    A->>P: Lock user, store credential, insert PASSKEY_REGISTERED
    P->>DB: Insert passkey_credentials
    A-->>B: 201 registered
    Note over A,B: No session is created by registration
```

### 16.6 Passkey login

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Express API
    participant P as Prisma
    participant DB as PostgreSQL
    participant W as WebAuthn authenticator

    B->>A: POST /api/auth/passkey/login/options with empty object
    A->>P: Create 32-byte challenge
    P->>DB: Insert passkey_authentication_challenges
    A-->>B: ceremonyId and discoverable options
    B->>W: navigator.credentials.get
    W-->>B: Assertion response
    B->>A: POST /api/auth/passkey/login/verify
    A->>P: Atomically claim challenge
    A->>P: Look up credential and active user
    P->>DB: SELECT credential and user
    A->>A: Check userHandle, counter state, and signature
    alt Assertion valid
        A->>P: Conditionally update counter and create session
        P->>DB: Update credential, insert session, insert LOGIN_SUCCEEDED
        A-->>B: 200 authenticated with PASSKEY plus cookies
    else Assertion invalid or counter anomaly
        A->>P: Insert failure or anomaly event
        A-->>B: 401 or error response
    end
```

### 16.7 Authenticated mutation: password change

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Express API
    participant P as Prisma
    participant DB as PostgreSQL

    B->>A: GET /api/auth/csrf with session cookie
    A-->>B: csrfToken and CSRF cookie
    B->>A: POST /api/auth/password/change with currentPassword, newPassword, X-CSRF-Token
    A->>A: Require session, validate CSRF, apply mutation limiter
    A->>A: Validate exact body and new-password policy
    A->>P: Load user and verify current password
    alt Current password invalid
        A->>P: Insert PASSWORD_CHANGED denied event
        A-->>B: 400 INVALID_CURRENT_PASSWORD
    else Password absent
        A-->>B: 409 PASSWORD_NOT_SET
    else Current password valid
        A->>A: Hash new password with Argon2id
        A->>P: Compare-and-swap password hash
        P->>DB: Update user password hash
        A->>P: Revoke other active sessions
        P->>DB: Update sessions and insert SESSION_REVOKED events
        P->>DB: Insert PASSWORD_CHANGED success event
        A-->>B: 200 password-changed with revokedSessions
    end
```

### 16.8 Logout

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Express API
    participant P as Prisma
    participant DB as PostgreSQL

    B->>A: POST /api/auth/logout with session and CSRF cookies
    alt No session cookie
        A-->>B: 204 with no cookie changes
    else Cookie present but invalid or expired
        A-->>B: 204 with session and CSRF cookies cleared
    else Valid session without CSRF
        A-->>B: 403 CSRF_REJECTED
    else Valid session with CSRF
        A->>P: Update session revokedAt and insert LOGOUT_SUCCEEDED
        P->>DB: Commit revocation and event
        A-->>B: 204 with session and CSRF cookies cleared
    end
```

### 16.9 Research attempt recording and CSV export

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Express API
    participant P as Prisma
    participant DB as PostgreSQL

    B->>A: POST /api/research/experiments with name and authMethod and CSRF
    A->>A: Require session and CSRF, validate exact body
    A->>P: Create experiment for request.user.id
    P->>DB: Insert research_experiments
    A-->>B: 201 experiment
    B->>B: Track attempt with performance.now and clientAttemptId
    B->>A: POST /api/research/experiments/EXPERIMENT_ID/attempts with timing and outcome and CSRF
    A->>A: Require session and CSRF, validate method, times, duration, outcome, category
    A->>P: Verify experiment ownership and matching method
    P->>DB: SELECT experiment
    alt New clientAttemptId
        A->>P: Insert attempt
        P->>DB: Insert research_attempts
        A-->>B: 201 recorded with attemptId
    else Duplicate clientAttemptId
        A-->>B: 200 recorded with duplicate true
    end
    B->>A: GET /api/research/summary with filters
    A->>P: Load user-scoped attempts
    P->>DB: SELECT research_attempts
    A->>A: Compute counts, rates, medians, categories, timeline
    A-->>B: 200 summary
    B->>A: GET /api/research/export.csv with filters
    A->>P: Load user-scoped attempts
    A->>A: Escape CSV and prefix formula-leading characters
    A-->>B: 200 text/csv attachment
```

**Data-flow evidence:** S/T for all diagrams. The research POST endpoints have no request limiter; the diagrams do not show one because none is wired in `server/app.js`.

---

## 17. Security Assessment

### 17.1 Overall assessment

The reviewed system is a **well-instrumented academic prototype** with several genuine security-building choices:

- password hashing with a modern memory-hard KDF,
- opaque server-side sessions with hash-at-rest storage,
- a custom double-submit CSRF implementation,
- TOTP encryption and replay protection,
- real WebAuthn signature verification with origin/RP/challenge checks,
- single-use challenges and enrollment grants with conditional database claims,
- ownership checks and database constraints,
- security headers, request IDs, safe error envelopes, and security events.

Those strengths should not be converted into a production-readiness claim. The system also lacks fundamental production capabilities: real email, account recovery, account deletion/disable, distributed rate limiting, monitoring, backups, TLS/reverse-proxy deployment, and live end-to-end verification. The production entry point is deliberately blocked by the development-only mailer.

### 17.2 Strengths

1. **Credential storage is not plaintext.** Passwords use Argon2id; session/enrollment/challenge tokens are hashed; TOTP secrets are encrypted; recovery codes are HMAC-protected.
2. **Session design is server-side and bounded.** Random opaque tokens, HttpOnly cookies, hash-at-rest storage, idle and absolute expiry, and revocation on sensitive changes.
3. **WebAuthn verification is not simulated in production code.** The server calls the real `@simplewebauthn/server` verification path with expected challenge, origin, RP ID, and user-verification requirements. The test suite uses synthetic keys, but the production code path is real.
4. **Challenge and grant reuse is addressed.** Conditional claims and consumed timestamps reduce replay and double-use risk.
5. **Authorization is session-derived.** User IDs for ownership checks come from the validated session, and research experiments use a composite ownership/method foreign key.
6. **The design is unusually explicit about development limitations.** The mailer refuses non-development use, and `docs/SECURITY_DESIGN.md` documents test limitations rather than presenting mocks as live proof.
7. **Research export has a concrete injection defense.** Formula-leading CSV cells are prefixed, and the export is user-scoped.
8. **Error handling is generic in the places that matter.** Login and registration avoid distinct account-existence responses in the reviewed source, and unexpected errors return a generic `500` envelope.

### 17.3 Principal weaknesses and production blockers

| Finding | Severity for production | Evidence | Why it matters |
|---|---|---|---|
| Development-only mailer blocks production startup. | Blocker | S | No production process can start under `NODE_ENV=production`. |
| No production email, email verification, password reset, email change, or account recovery. | Blocker for real users | N | Users who lose credentials/email can be permanently locked out; email ownership is unproven. |
| No account deletion or disable API. | High | N | Privacy erasure and abuse response cannot be performed through the application. |
| No live end-to-end/browser/authenticator/DB concurrency verification. | High verification gap | U | Mock/synthetic tests do not prove real interoperability or race behavior. |
| Rate limiting is process-local and incomplete. | High under scaling | S | Restarts and multiple instances reset/avoid limits; research writes and some routes are unthrottled. |
| No monitoring, alerting, backups, or restore procedure. | High operations gap | N | Failures and data loss are not operationally addressed. |
| No TLS/reverse proxy/CORS/static-host deployment. | Blocker for production | N | Secure cookies, HTTPS WebAuthn origins, and same-origin API assumptions are unmet. |
| Attestation is `none` and there is no authenticator trust policy. | Medium/High | S | The server verifies assertions but not authenticator provenance. |
| Research attempts are client-reported. | High for research validity | S | Data can be fabricated; it is not an authentication audit trail. |
| TOTP is phishable. | Medium | S | TOTP is not origin-bound; passkeys are the phishing-resistant path. |
| Some declared security events are never emitted. | Medium audit gap | S | Event labels/enum values can overstate audit coverage. |
| No cleanup of expired sessions/challenges. | Medium operations | S | Table growth and stale-state accumulation. |
| Static health endpoint. | Medium orchestration | S | Health does not reflect database readiness. |
| Last-passkey guard is broader than “last login method.” | Low/Medium usability | S | A password account with one passkey cannot revoke that passkey through the UI/API. |
| TOTP challenge and session creation use separate transactions. | Low/Medium availability | S | A failure after challenge consumption can require a new login attempt. |
| Stale documentation and test-count mismatch. | Medium documentation integrity | S | Reviewers may rely on claims that no longer match the source. |

### 17.4 Verification gaps ranked by impact

1. **No live database run.** Migration application, constraints, row locks, and concurrent challenge claims were not exercised against PostgreSQL in this pass.
2. **No real browser/authenticator run.** WebAuthn interoperability, platform authenticator behavior, and UI flows were not exercised.
3. **No test execution.** The 176 defined cases were not run; no current pass count is claimed.
4. **No production startup test.** The known mailer block prevents it under production configuration.
5. **No frontend test suite.** The SPA has no unit or E2E tests in the reviewed tree.
6. **No accessibility/security-header inspection of the served HTML.** The API middleware does not control Vite’s HTML response.
7. **No operational exercise.** Backups, restore, monitoring, key rotation, and incident response were not tested because they are not implemented.

### 17.5 Documentation drift

The repository’s older security documents should be read as historical. Specific conflicts:

| Older claim | Current source observation |
|---|---|
| Duplicate password registration returns `409`. | The current handler uses generic acceptance; `EMAIL_ALREADY_REGISTERED` exists as a class but is not the observed registration behavior. |
| Sessions survive passkey revocation and TOTP disable. | Current handlers revoke other sessions in those flows. |
| Passkey endpoints have no rate limit. | Current route table applies passkey ceremony limiters. |
| 177/177 tests pass. | The current tree defines 176 cases; no test run was performed in this pass. |
| Manual Windows Hello was not tested. | This caveat remains accurate and should not be replaced with an unverified success claim. |

The current code and schema are the authority for this document. Proposals in `docs/SECURITY_REMEDIATION.md` are not implemented merely because they are written down.

### 17.6 Recommended next steps — proposals only, not implemented

These are documentation recommendations, not changes made by this task.

1. **Run the existing suite in a controlled environment** and record the exact command, environment, counts, failures, and date. Resolve the 176 vs. 177 discrepancy.
2. **Run a live PostgreSQL migration/concurrency validation**, including concurrent grant/challenge claims and session revocation.
3. **Perform a real browser and platform-authenticator test**, including Windows Hello or an equivalent, and record pass/fail without exposing secrets.
4. **Implement production email and account recovery** only in a separate, approved task: verification, reset, email change, and a recovery policy.
5. **Add account deletion/disable** with audit events and a data-retention policy.
6. **Replace process-local rate limiting** with a shared store if the system will run multiple instances; add limits to research writes and evaluate logout/GET abuse.
7. **Add operational controls**: TLS/reverse proxy, backups/restore tests, monitoring/alerting, log retention, key rotation, and graceful shutdown.
8. **Define a WebAuthn attestation policy** or explicitly accept `none` with a documented risk decision.
9. **Make health checks dependency-aware** or add a separate readiness check.
10. **Link research attempts to server-side evidence** if the research question requires tamper resistance; otherwise state clearly in the methodology that the data is self-reported.
11. **Address audit coverage**: emit or remove declared events, and add request/attempt correlation if needed.
12. **Update or archive stale security documentation** so reviewers do not rely on superseded claims.

### 17.7 Assessment conclusion

- **As an academic prototype:** the source demonstrates a credible, layered authentication design and a meaningful test harness. It is suitable for controlled research and further validation.
- **As a production authentication service:** it is **not production-ready**. The blocking gaps are real email/account recovery, deployment security, operational controls, distributed rate limiting, and live end-to-end verification.
- **As a security proof:** this document is **not** a penetration test, certification, or guarantee. No live exploit testing, real-authenticator test, or live database concurrency test was performed.

---

## 18. Glossary

| Term | Meaning in this project |
|---|---|
| **Argon2id** | Memory-hard password hashing function; the application uses the Argon2id variant with fixed parameters. |
| **Attestation** | WebAuthn statement about an authenticator’s provenance. This project requests `none`, so it does not evaluate provenance. |
| **Authenticator** | Hardware or platform component that holds a passkey private key and performs WebAuthn ceremonies. |
| **Ceremony** | A WebAuthn registration or authentication exchange, identified by a ceremony ID and challenge. |
| **Challenge** | Random server-generated value that a WebAuthn response must be signed over. |
| **CSRF** | Cross-Site Request Forgery; the project uses a double-submit cookie and `X-CSRF-Token` header. |
| **Discoverable credential** | A passkey that the authenticator can select without the server first naming the user; used by the login options flow. |
| **Enrollment grant** | One-time, short-lived permission delivered by email that allows passkey registration for an account. |
| **HMAC** | Keyed hash used here to protect recovery codes with a server-side pepper. |
| **Idle timeout** | Session expiry extended by activity, capped by the absolute expiry; default 30 minutes. |
| **Absolute timeout** | Fixed maximum session lifetime; default 8 hours. |
| **HttpOnly** | Cookie attribute that prevents JavaScript access; used for the session cookie. |
| **Last credential / last passkey guard** | Server rule that refuses to revoke the only active passkey. |
| **Mailpit** | Development SMTP capture service and web mailbox used for enrollment links. It is not production email. |
| **Passkey** | WebAuthn credential backed by a public/private key pair; the private key remains in the authenticator. |
| **Pepper** | Server-side secret mixed into recovery-code hashing; stored in configuration, not with the code hashes. |
| **Prisma** | ORM/client used for database access; the project uses the PostgreSQL adapter. |
| **Recovery code** | Single-use code that can substitute for a TOTP code when the TOTP device is unavailable. |
| **RP ID** | WebAuthn Relying Party identifier; credentials are scoped to it. Default here is `localhost`. |
| **SameSite** | Cookie attribute controlling cross-site sending; default is `strict`. |
| **Security event** | Audit-style row recording an authentication or security-relevant action. |
| **Session** | Server-side record representing an authenticated browser session; the browser holds an opaque token. |
| **TOTP** | Time-based one-time password; 6 digits, 30-second period, SHA-1 HOTP in this implementation. |
| **User verification (UV)** | WebAuthn requirement that the authenticator verify the user (for example, biometric or PIN). The project requires it. |
| **WebAuthn** | Web standard for public-key authentication; implemented through `@simplewebauthn/server` and `@simplewebauthn/browser`. |
| **`lastUsedStep`** | Stored TOTP time step used to reject replay of a previously accepted code. |
| **`clock_timestamp()`** | PostgreSQL function used for server-side session-time updates. |
| **`no-store`** | Cache-Control directive used on API responses to discourage caching. |

---

## Appendix A. Source evidence map

| Topic | Primary files inspected |
|---|---|
| API construction and route table | `server/app.js`, `server/index.js` |
| Configuration and validation | `server/security/config.js`, `server/security/validation.js`, `server/security/cookies.js` |
| Errors and middleware | `server/security/errors.js`, `server/security/middleware.js`, `server/security/session-middleware.js` |
| Request/failure rate limiting | `server/security/request-rate-limit.js`, `server/auth/rate-limit.js` |
| Sessions | `server/auth/session.js`, `server/auth/session-management.js`, `server/auth/csrf.js` |
| Password | `server/auth/password.js`, `server/auth/password-hash.js` |
| TOTP | `server/auth/totp.js`, `server/security/totp-crypto.js` |
| Passkey registration | `server/auth/passkey-registration.js`, `server/auth/development-mailer.js` |
| Passkey authentication | `server/auth/passkey-authentication.js` |
| Credentials | `server/auth/credentials.js` |
| Security events | `server/auth/security-events.js`, `server/auth/audit.js` |
| Research | `server/auth/research.js`, `server/research/metrics.js`, `server/research/csv.js` |
| Database | `server/db/client.js`, `server/db/check-connection.js`, `prisma/schema.prisma`, all migration SQL files |
| Frontend shell and routing | `src/main.tsx`, `src/App.tsx`, `src/routes.ts`, `src/navigation.ts`, `src/theme.ts`, `src/hooks/useTheme.ts`, `src/hooks/useCurrentAccount.ts` |
| Frontend API | All files in `src/api/` |
| Frontend pages | All eight files in `src/pages/` |
| Frontend research | `src/research/tracker.ts` |
| Frontend layout/security panels | `src/components/AppShell.tsx`, `src/components/PasswordSecurityPanel.tsx`, `src/components/TotpSecurityPanel.tsx` |
| Frontend localization | `src/lib/english-validation.ts` |
| Tests | All 16 `tests/*.test.js` files, `tests/helpers/passkey-app.js`, `tests/helpers/webauthn-fixture.js` |
| Configuration files | `package.json`, `vite.config.ts`, `prisma.config.ts`, `docker-compose.yml`, `.env.example`, `.gitignore`, `index.html`, TypeScript configs |
| Existing documentation | `docs/SECURITY_DESIGN.md`, `docs/RESEARCH_METHODOLOGY.md`, relevant sections of `docs/SECURITY_EVALUATION.md`, `docs/SECURITY_REMEDIATION.md` |
| Diagnostics | `check-grants.mjs`, `test-mailpit.mjs` (presence and purpose inspected) |

## Appendix B. Inspection limits

The following were **not** inspected in detail or executed:

- `node_modules/` contents and dependency source.
- `server/generated/prisma/` generated client internals.
- Built output in `dist/`.
- The root `*.zip` archives.
- Binary font files.
- Every presentational component not listed in Appendix A (for example, `Button.tsx`, `Card.tsx`, `Icon.tsx`, `TextField.tsx`, `ResearchCharts.tsx`).
- Full contents of every historical documentation section; only relevant sections were read.
- Any live PostgreSQL database, Mailpit mailbox, browser session, authenticator, or production environment.
- The automated test suite, type checker, build, server, and migration commands.

## Document integrity statement

This document was created as a read-only investigation deliverable. During this documentation task, no application source code, frontend or backend component, database schema, migration, database record, environment variable, or configuration file was modified. No missing feature described in this document was implemented. The only file created by this documentation task is `docs/SYSTEM_ARCHITECTURE_AND_SECURITY.md`.

**Working-tree note:** `git status` at the time of this inspection shows pre-existing modified and untracked files in the repository that are unrelated to this documentation task. This task did not edit those files. Their presence means the worktree is not clean relative to `HEAD`; it is not evidence that this documentation pass changed application code.
