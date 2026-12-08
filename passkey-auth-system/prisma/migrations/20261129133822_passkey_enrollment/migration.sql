-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuthenticatorTransport" ADD VALUE 'CABLE';
ALTER TYPE "AuthenticatorTransport" ADD VALUE 'SMART_CARD';

-- CreateTable
CREATE TABLE "passkey_enrollment_grants" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID NOT NULL,
    "token_hash" BYTEA NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "consumed_at" TIMESTAMPTZ(3),

    CONSTRAINT "passkey_enrollment_grants_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "passkey_registration_challenges" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID NOT NULL,
    "challenge" BYTEA NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "consumed_at" TIMESTAMPTZ(3),

    CONSTRAINT "passkey_registration_challenges_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "passkey_enrollment_grants_token_hash_key" ON "passkey_enrollment_grants"("token_hash");

-- CreateIndex
CREATE INDEX "passkey_enrollment_grants_user_id_consumed_at_expires_at_idx" ON "passkey_enrollment_grants"("user_id", "consumed_at", "expires_at");

-- CreateIndex
CREATE INDEX "passkey_enrollment_grants_expires_at_idx" ON "passkey_enrollment_grants"("expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "passkey_registration_challenges_challenge_key" ON "passkey_registration_challenges"("challenge");

-- CreateIndex
CREATE INDEX "passkey_registration_challenges_user_id_consumed_at_expires_idx" ON "passkey_registration_challenges"("user_id", "consumed_at", "expires_at");

-- CreateIndex
CREATE INDEX "passkey_registration_challenges_expires_at_idx" ON "passkey_registration_challenges"("expires_at");

-- AddForeignKey
ALTER TABLE "passkey_enrollment_grants" ADD CONSTRAINT "passkey_enrollment_grants_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "passkey_registration_challenges" ADD CONSTRAINT "passkey_registration_challenges_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddCheckConstraints
ALTER TABLE "passkey_enrollment_grants"
    ADD CONSTRAINT "passkey_enrollment_grants_token_hash_length_check" CHECK (octet_length("token_hash") = 32),
    ADD CONSTRAINT "passkey_enrollment_grants_expiry_after_creation_check" CHECK ("expires_at" > "created_at"),
    ADD CONSTRAINT "passkey_enrollment_grants_consumption_within_lifetime_check" CHECK ("consumed_at" IS NULL OR ("consumed_at" >= "created_at" AND "consumed_at" <= "expires_at"));

ALTER TABLE "passkey_registration_challenges"
    ADD CONSTRAINT "passkey_registration_challenges_challenge_length_check" CHECK (octet_length("challenge") = 32),
    ADD CONSTRAINT "passkey_registration_challenges_expiry_after_creation_check" CHECK ("expires_at" > "created_at"),
    ADD CONSTRAINT "passkey_registration_challenges_consumption_within_lifetime_check" CHECK ("consumed_at" IS NULL OR ("consumed_at" >= "created_at" AND "consumed_at" <= "expires_at"));
