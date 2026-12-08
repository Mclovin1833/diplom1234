-- CreateEnum
CREATE TYPE "ResearchAttemptOutcome" AS ENUM ('SUCCESS', 'FAILURE', 'CANCELLED', 'EXPIRED', 'ERROR');

-- CreateEnum
CREATE TYPE "ResearchErrorCategory" AS ENUM ('INVALID_CREDENTIALS', 'INVALID_TOTP', 'INVALID_PASSKEY', 'RATE_LIMITED', 'USER_CANCELLED', 'EXPIRED_CHALLENGE', 'NETWORK_ERROR', 'SERVER_ERROR', 'OTHER');

-- CreateTable
CREATE TABLE "research_experiments" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID NOT NULL,
    "name" VARCHAR(120) NOT NULL,
    "auth_method" "AuthMethod" NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "research_experiments_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "research_attempts" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "experiment_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "auth_method" "AuthMethod" NOT NULL,
    "client_attempt_id" UUID NOT NULL,
    "started_at" TIMESTAMPTZ(3) NOT NULL,
    "completed_at" TIMESTAMPTZ(3) NOT NULL,
    "duration_ms" INTEGER NOT NULL,
    "outcome" "ResearchAttemptOutcome" NOT NULL,
    "error_category" "ResearchErrorCategory",
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "research_attempts_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "research_experiments_user_id_created_at_idx" ON "research_experiments"("user_id", "created_at");

-- CreateIndex
CREATE UNIQUE INDEX "research_experiments_id_user_id_auth_method_key" ON "research_experiments"("id", "user_id", "auth_method");

-- CreateIndex
CREATE INDEX "research_attempts_user_id_completed_at_idx" ON "research_attempts"("user_id", "completed_at");

-- CreateIndex
CREATE INDEX "research_attempts_user_id_auth_method_completed_at_idx" ON "research_attempts"("user_id", "auth_method", "completed_at");

-- CreateIndex
CREATE INDEX "research_attempts_experiment_id_completed_at_idx" ON "research_attempts"("experiment_id", "completed_at");

-- CreateIndex
CREATE UNIQUE INDEX "research_attempts_experiment_id_client_attempt_id_key" ON "research_attempts"("experiment_id", "client_attempt_id");

-- AddForeignKey
ALTER TABLE "research_experiments" ADD CONSTRAINT "research_experiments_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "research_attempts" ADD CONSTRAINT "research_attempts_experiment_id_user_id_auth_method_fkey" FOREIGN KEY ("experiment_id", "user_id", "auth_method") REFERENCES "research_experiments"("id", "user_id", "auth_method") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddCheckConstraint
ALTER TABLE "research_experiments"
  ADD CONSTRAINT "research_experiments_name_check"
    CHECK (char_length(btrim("name")) BETWEEN 1 AND 120);

ALTER TABLE "research_attempts"
  ADD CONSTRAINT "research_attempts_time_order_check"
    CHECK ("completed_at" >= "started_at"),
  ADD CONSTRAINT "research_attempts_duration_check"
    CHECK ("duration_ms" >= 0 AND "duration_ms" <= 1800000),
  ADD CONSTRAINT "research_attempts_success_category_check"
    CHECK ("outcome" <> 'SUCCESS' OR "error_category" IS NULL);
