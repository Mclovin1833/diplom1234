-- CreateEnum
CREATE TYPE "UserStatus" AS ENUM ('ACTIVE', 'DISABLED');

-- CreateEnum
CREATE TYPE "AuthMethod" AS ENUM ('PASSWORD', 'PASSWORD_TOTP', 'PASSKEY');

-- CreateEnum
CREATE TYPE "AuthenticatorDeviceType" AS ENUM ('SINGLE_DEVICE', 'MULTI_DEVICE', 'UNKNOWN');

-- CreateEnum
CREATE TYPE "AuthenticatorAttachment" AS ENUM ('PLATFORM', 'CROSS_PLATFORM');

-- CreateEnum
CREATE TYPE "AuthenticatorTransport" AS ENUM ('USB', 'NFC', 'BLE', 'INTERNAL', 'HYBRID');

-- CreateEnum
CREATE TYPE "SessionRevocationReason" AS ENUM ('LOGOUT', 'ROTATED', 'CREDENTIAL_CHANGED', 'USER_DISABLED', 'USER_DELETED', 'SECURITY_EVENT', 'ADMIN', 'EXPIRED', 'IDLE_TIMEOUT');

-- CreateEnum
CREATE TYPE "SecurityEventOutcome" AS ENUM ('SUCCESS', 'FAILURE', 'DENIED');

-- CreateEnum
CREATE TYPE "SecurityEventType" AS ENUM ('USER_REGISTERED', 'USER_DISABLED', 'USER_DELETED', 'LOGIN_SUCCEEDED', 'LOGIN_FAILED', 'LOGOUT_SUCCEEDED', 'SESSION_EXPIRED', 'SESSION_REVOKED', 'SESSION_ROTATED', 'PASSWORD_CHANGED', 'TOTP_ENROLLMENT_STARTED', 'TOTP_ENABLED', 'TOTP_DISABLED', 'TOTP_VERIFICATION_FAILED', 'PASSKEY_REGISTRATION_STARTED', 'PASSKEY_REGISTERED', 'PASSKEY_REGISTRATION_FAILED', 'PASSKEY_AUTHENTICATION_FAILED', 'PASSKEY_REVOKED', 'PASSKEY_COUNTER_ANOMALY', 'AUTH_RATE_LIMITED', 'CSRF_REJECTED');

-- CreateTable
CREATE TABLE "users" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "email" VARCHAR(320) NOT NULL,
    "display_name" VARCHAR(200),
    "password_hash" TEXT,
    "status" "UserStatus" NOT NULL DEFAULT 'ACTIVE',
    "deleted_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "users_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "passkey_credentials" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID NOT NULL,
    "credential_id" BYTEA NOT NULL,
    "public_key" BYTEA NOT NULL,
    "sign_counter" BIGINT NOT NULL DEFAULT 0,
    "backup_eligible" BOOLEAN NOT NULL DEFAULT false,
    "backup_state" BOOLEAN NOT NULL DEFAULT false,
    "device_type" "AuthenticatorDeviceType" NOT NULL DEFAULT 'UNKNOWN',
    "authenticator_attachment" "AuthenticatorAttachment",
    "transports" "AuthenticatorTransport"[] DEFAULT ARRAY[]::"AuthenticatorTransport"[],
    "aaguid" BYTEA,
    "label" VARCHAR(100),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_used_at" TIMESTAMPTZ(3),
    "revoked_at" TIMESTAMPTZ(3),

    CONSTRAINT "passkey_credentials_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "totp_credentials" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID NOT NULL,
    "secret_ciphertext" BYTEA NOT NULL,
    "nonce" BYTEA NOT NULL,
    "auth_tag" BYTEA NOT NULL,
    "key_version" INTEGER NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "confirmed_at" TIMESTAMPTZ(3),
    "last_used_step" BIGINT,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "totp_credentials_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "sessions" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID NOT NULL,
    "token_hash" BYTEA NOT NULL,
    "auth_method" "AuthMethod" NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_seen_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "idle_expires_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP + INTERVAL '30 minutes',
    "expires_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP + INTERVAL '8 hours',
    "revoked_at" TIMESTAMPTZ(3),
    "revocation_reason" "SessionRevocationReason",

    CONSTRAINT "sessions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "security_events" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID,
    "session_id" UUID,
    "event_type" "SecurityEventType" NOT NULL,
    "auth_method" "AuthMethod",
    "outcome" "SecurityEventOutcome" NOT NULL,
    "reason_code" VARCHAR(64),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "security_events_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "users_email_key" ON "users"("email");

-- CreateIndex
CREATE INDEX "users_deleted_at_idx" ON "users"("deleted_at");

-- CreateIndex
CREATE UNIQUE INDEX "passkey_credentials_credential_id_key" ON "passkey_credentials"("credential_id");

-- CreateIndex
CREATE INDEX "passkey_credentials_user_id_revoked_at_idx" ON "passkey_credentials"("user_id", "revoked_at");

-- CreateIndex
CREATE UNIQUE INDEX "totp_credentials_user_id_key" ON "totp_credentials"("user_id");

-- CreateIndex
CREATE UNIQUE INDEX "sessions_token_hash_key" ON "sessions"("token_hash");

-- CreateIndex
CREATE INDEX "sessions_user_id_revoked_at_idx" ON "sessions"("user_id", "revoked_at");

-- CreateIndex
CREATE INDEX "sessions_expires_at_idx" ON "sessions"("expires_at");

-- CreateIndex
CREATE INDEX "sessions_idle_expires_at_idx" ON "sessions"("idle_expires_at");

-- CreateIndex
CREATE INDEX "security_events_user_id_created_at_idx" ON "security_events"("user_id", "created_at");

-- CreateIndex
CREATE INDEX "security_events_session_id_created_at_idx" ON "security_events"("session_id", "created_at");

-- CreateIndex
CREATE INDEX "security_events_event_type_created_at_idx" ON "security_events"("event_type", "created_at");

-- AddForeignKey
ALTER TABLE "passkey_credentials" ADD CONSTRAINT "passkey_credentials_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "totp_credentials" ADD CONSTRAINT "totp_credentials_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "sessions" ADD CONSTRAINT "sessions_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "security_events" ADD CONSTRAINT "security_events_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "security_events" ADD CONSTRAINT "security_events_session_id_fkey" FOREIGN KEY ("session_id") REFERENCES "sessions"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "users"
  ADD CONSTRAINT "users_email_normalized_check"
    CHECK (
      "email" = lower(btrim("email"))
      AND length(btrim("email")) > 0
    ),
  ADD CONSTRAINT "users_deleted_requires_disabled_check"
    CHECK ("deleted_at" IS NULL OR "status" = 'DISABLED');

ALTER TABLE "passkey_credentials"
  ADD CONSTRAINT "passkey_credentials_id_non_empty_check"
    CHECK (octet_length("credential_id") > 0),
  ADD CONSTRAINT "passkey_credentials_public_key_non_empty_check"
    CHECK (octet_length("public_key") > 0),
  ADD CONSTRAINT "passkey_credentials_aaguid_length_check"
    CHECK ("aaguid" IS NULL OR octet_length("aaguid") = 16),
  ADD CONSTRAINT "passkey_credentials_counter_non_negative_check"
    CHECK ("sign_counter" >= 0),
  ADD CONSTRAINT "passkey_credentials_backup_state_check"
    CHECK ("backup_state" = FALSE OR "backup_eligible" = TRUE);

ALTER TABLE "totp_credentials"
  ADD CONSTRAINT "totp_credentials_key_version_check"
    CHECK ("key_version" > 0),
  ADD CONSTRAINT "totp_credentials_nonce_length_check"
    CHECK (octet_length("nonce") = 12),
  ADD CONSTRAINT "totp_credentials_auth_tag_length_check"
    CHECK (octet_length("auth_tag") = 16),
  ADD CONSTRAINT "totp_credentials_ciphertext_non_empty_check"
    CHECK (octet_length("secret_ciphertext") > 0),
  ADD CONSTRAINT "totp_credentials_enabled_confirmed_check"
    CHECK ("enabled" = FALSE OR "confirmed_at" IS NOT NULL),
  ADD CONSTRAINT "totp_credentials_last_used_step_check"
    CHECK ("last_used_step" IS NULL OR "last_used_step" >= 0);

ALTER TABLE "sessions"
  ADD CONSTRAINT "sessions_token_hash_length_check"
    CHECK (octet_length("token_hash") = 32),
  ADD CONSTRAINT "sessions_expiry_after_creation_check"
    CHECK ("expires_at" > "created_at"),
  ADD CONSTRAINT "sessions_idle_expiry_after_creation_check"
    CHECK ("idle_expires_at" > "created_at"),
  ADD CONSTRAINT "sessions_idle_within_absolute_expiry_check"
    CHECK ("idle_expires_at" <= "expires_at"),
  ADD CONSTRAINT "sessions_idle_expiry_after_last_seen_check"
    CHECK ("idle_expires_at" > "last_seen_at"),
  ADD CONSTRAINT "sessions_revocation_consistency_check"
    CHECK (("revoked_at" IS NULL) = ("revocation_reason" IS NULL));
