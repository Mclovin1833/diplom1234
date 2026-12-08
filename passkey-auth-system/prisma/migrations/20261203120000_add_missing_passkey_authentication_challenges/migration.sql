-- CreateTable
CREATE TABLE "passkey_authentication_challenges" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "challenge" BYTEA NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "consumed_at" TIMESTAMPTZ(3),

    CONSTRAINT "passkey_authentication_challenges_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "passkey_authentication_challenges_challenge_key" ON "passkey_authentication_challenges"("challenge");

-- CreateIndex
CREATE INDEX "passkey_authentication_challenges_consumed_at_expires_at_idx" ON "passkey_authentication_challenges"("consumed_at", "expires_at");

-- CreateIndex
CREATE INDEX "passkey_authentication_challenges_expires_at_idx" ON "passkey_authentication_challenges"("expires_at");

-- AddCheckConstraints
ALTER TABLE "passkey_authentication_challenges"
    ADD CONSTRAINT "passkey_authentication_challenges_challenge_length_check" CHECK (octet_length("challenge") = 32),
    ADD CONSTRAINT "passkey_authentication_challenges_expiry_after_creation_check" CHECK ("expires_at" > "created_at"),
    ADD CONSTRAINT "passkey_authentication_challenges_consumption_within_lifetime_check" CHECK ("consumed_at" IS NULL OR ("consumed_at" >= "created_at" AND "consumed_at" <= "expires_at"));
