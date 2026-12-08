-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.

ALTER TYPE "SecurityEventType" ADD VALUE 'TOTP_VERIFICATION_SUCCEEDED';
ALTER TYPE "SecurityEventType" ADD VALUE 'RECOVERY_CODE_USED';
ALTER TYPE "SecurityEventType" ADD VALUE 'RECOVERY_CODES_REGENERATED';

-- AlterTable
ALTER TABLE "totp_credentials" ADD COLUMN "pending_expires_at" TIMESTAMPTZ(3);

-- CreateTable
CREATE TABLE "totp_login_challenges" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID NOT NULL,
    "token_hash" BYTEA NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "consumed_at" TIMESTAMPTZ(3),
    "failed_attempts" INTEGER NOT NULL DEFAULT 0,
    "last_failed_at" TIMESTAMPTZ(3),

    CONSTRAINT "totp_login_challenges_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "totp_recovery_codes" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID NOT NULL,
    "code_hash" BYTEA NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "used_at" TIMESTAMPTZ(3),

    CONSTRAINT "totp_recovery_codes_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "totp_login_challenges_token_hash_key" ON "totp_login_challenges"("token_hash");

-- CreateIndex
CREATE INDEX "totp_login_challenges_user_id_consumed_at_expires_at_idx" ON "totp_login_challenges"("user_id", "consumed_at", "expires_at");

-- CreateIndex
CREATE INDEX "totp_login_challenges_expires_at_idx" ON "totp_login_challenges"("expires_at");

-- CreateIndex
CREATE INDEX "totp_recovery_codes_user_id_used_at_idx" ON "totp_recovery_codes"("user_id", "used_at");

-- CreateIndex
CREATE UNIQUE INDEX "totp_recovery_codes_user_id_code_hash_key" ON "totp_recovery_codes"("user_id", "code_hash");

-- AddForeignKey
ALTER TABLE "totp_login_challenges" ADD CONSTRAINT "totp_login_challenges_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "totp_recovery_codes" ADD CONSTRAINT "totp_recovery_codes_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddCheckConstraint
ALTER TABLE "totp_login_challenges"
  ADD CONSTRAINT "totp_login_challenges_token_hash_length_check"
    CHECK (octet_length("token_hash") = 32),
  ADD CONSTRAINT "totp_login_challenges_expiry_after_creation_check"
    CHECK ("expires_at" > "created_at"),
  ADD CONSTRAINT "totp_login_challenges_failed_attempts_check"
    CHECK ("failed_attempts" >= 0);

ALTER TABLE "totp_recovery_codes"
  ADD CONSTRAINT "totp_recovery_codes_code_hash_length_check"
    CHECK (octet_length("code_hash") = 32);
