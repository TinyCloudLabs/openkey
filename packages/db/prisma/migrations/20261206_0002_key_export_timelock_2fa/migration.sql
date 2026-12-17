-- TC-1441 Track 4: key export with a mandatory 24-hour timelock and mandatory two-factor authentication.
-- Every timestamp here is TIMESTAMPTZ(3), so comparisons with clock_timestamp() never depend on the session TimeZone.

-- AlterTable
ALTER TABLE "ethereum_keys" ADD COLUMN     "exportCount" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "lastExportedAt" TIMESTAMPTZ(3);

-- CreateTable
CREATE TABLE "user_totp_factor" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "sealedSecret" TEXT NOT NULL,
    "sealingContext" TEXT NOT NULL,
    "label" TEXT,
    "verifiedAt" TIMESTAMPTZ(3),
    "lastUsedStep" BIGINT NOT NULL DEFAULT 0,
    "failedAttempts" INTEGER NOT NULL DEFAULT 0,
    "failedWindowStart" TIMESTAMPTZ(3),
    "lockedUntil" TIMESTAMPTZ(3),
    "enrolledVia" TEXT NOT NULL,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "user_totp_factor_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "key_export_request" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "assetType" TEXT NOT NULL DEFAULT 'ETHEREUM',
    "keyAddress" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'NOTIFYING',
    "requestedAt" TIMESTAMPTZ(3) NOT NULL,
    "unlockAt" TIMESTAMPTZ(3) NOT NULL,
    "claimExpiresAt" TIMESTAMPTZ(3) NOT NULL,
    "requestSessionId" TEXT,
    "requestIpMasked" TEXT,
    "requestUserAgent" TEXT,
    "requestFactor1" TEXT NOT NULL,
    "requestFactor2" TEXT NOT NULL,
    "timelockReceiptPayload" TEXT,
    "timelockReceiptMac" TEXT,
    "initialAlertSentAt" TIMESTAMPTZ(3),
    "initialAlertMessageId" TEXT,
    "reminder12hSentAt" TIMESTAMPTZ(3),
    "reminder12hMessageId" TEXT,
    "unlockAlertSentAt" TIMESTAMPTZ(3),
    "unlockAlertMessageId" TEXT,
    "completionAlertSentAt" TIMESTAMPTZ(3),
    "failed2faCount" INTEGER NOT NULL DEFAULT 0,
    "failed2faWindowStart" TIMESTAMPTZ(3),
    "failed2faLockedUntil" TIMESTAMPTZ(3),
    "claimedAt" TIMESTAMPTZ(3),
    "claimSessionId" TEXT,
    "claimFactor1" TEXT,
    "claimFactor2" TEXT,
    "claimEphemeralPubHash" TEXT,
    "cancelledAt" TIMESTAMPTZ(3),
    "cancelledReason" TEXT,
    "expiredAt" TIMESTAMPTZ(3),
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "key_export_request_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "key_export_cancel_token" (
    "tokenHash" TEXT NOT NULL,
    "exportId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "purpose" TEXT NOT NULL,
    "expiresAt" TIMESTAMPTZ(3) NOT NULL,
    "consumedAt" TIMESTAMPTZ(3),
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "key_export_cancel_token_pkey" PRIMARY KEY ("tokenHash")
);

-- CreateTable
CREATE TABLE "key_export_audit_event" (
    "id" TEXT NOT NULL,
    "occurredAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "userId" TEXT NOT NULL,
    "exportId" TEXT,
    "keyId" TEXT,
    "eventType" TEXT NOT NULL,
    "actor" TEXT NOT NULL,
    "metadata" JSONB,

    CONSTRAINT "key_export_audit_event_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "user_totp_factor_userId_key" ON "user_totp_factor"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "user_totp_factor_sealingContext_key" ON "user_totp_factor"("sealingContext");

-- CreateIndex
CREATE INDEX "key_export_request_userId_requestedAt_idx" ON "key_export_request"("userId", "requestedAt");

-- CreateIndex
CREATE INDEX "key_export_request_status_unlockAt_idx" ON "key_export_request"("status", "unlockAt");

-- CreateIndex
CREATE INDEX "key_export_request_status_claimExpiresAt_idx" ON "key_export_request"("status", "claimExpiresAt");

-- CreateIndex
CREATE INDEX "key_export_cancel_token_exportId_idx" ON "key_export_cancel_token"("exportId");

-- CreateIndex
CREATE INDEX "key_export_cancel_token_expiresAt_idx" ON "key_export_cancel_token"("expiresAt");

-- CreateIndex
CREATE INDEX "key_export_audit_event_userId_occurredAt_idx" ON "key_export_audit_event"("userId", "occurredAt");

-- CreateIndex
CREATE INDEX "key_export_audit_event_exportId_occurredAt_idx" ON "key_export_audit_event"("exportId", "occurredAt");

-- AddForeignKey
ALTER TABLE "user_totp_factor" ADD CONSTRAINT "user_totp_factor_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "key_export_request" ADD CONSTRAINT "key_export_request_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "key_export_cancel_token" ADD CONSTRAINT "key_export_cancel_token_exportId_fkey" FOREIGN KEY ("exportId") REFERENCES "key_export_request"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "key_export_audit_event" ADD CONSTRAINT "key_export_audit_event_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- ---------------------------------------------------------------------------------------------------------------
-- Structural guards on key_export_request
-- ---------------------------------------------------------------------------------------------------------------
ALTER TABLE "key_export_request"
  ADD CONSTRAINT "key_export_request_status_check"
    CHECK ("status" IN ('NOTIFYING', 'PENDING_TIMELOCK', 'READY_TO_CLAIM', 'COMPLETED', 'CANCELLED', 'EXPIRED')),
  ADD CONSTRAINT "key_export_request_asset_type_check"
    CHECK ("assetType" IN ('ETHEREUM')),
  ADD CONSTRAINT "key_export_request_timelock_24h_check"
    CHECK ("unlockAt" >= "requestedAt" + interval '24 hours'),
  ADD CONSTRAINT "key_export_request_claim_window_check"
    CHECK ("claimExpiresAt" = "unlockAt" + interval '24 hours'),
  -- Past NOTIFYING, an export always carries its TEE receipt and the accepted T+0 alert.
  ADD CONSTRAINT "key_export_request_alerted_check"
    CHECK ("status" NOT IN ('PENDING_TIMELOCK', 'READY_TO_CLAIM', 'COMPLETED')
      OR ("timelockReceiptPayload" IS NOT NULL AND "timelockReceiptMac" IS NOT NULL
          AND "initialAlertSentAt" IS NOT NULL AND "initialAlertMessageId" IS NOT NULL)),
  ADD CONSTRAINT "key_export_request_completed_check"
    CHECK ("status" <> 'COMPLETED' OR "claimedAt" IS NOT NULL),
  ADD CONSTRAINT "key_export_request_cancelled_check"
    CHECK ("status" <> 'CANCELLED' OR ("cancelledAt" IS NOT NULL AND "cancelledReason" IS NOT NULL)),
  ADD CONSTRAINT "key_export_request_expired_check"
    CHECK ("status" <> 'EXPIRED' OR "expiredAt" IS NOT NULL),
  ADD CONSTRAINT "key_export_request_cancelled_reason_check"
    CHECK ("cancelledReason" IS NULL OR "cancelledReason" IN (
      'user_session', 'email_link', 'panic_sign_out', 'panic_lock', 'account_locked', 'key_archived',
      'security_factor_changed', 'alert_email_bounced', 'email_became_undeliverable', 'initial_alert_failed'));

-- At most one active export per account.
CREATE UNIQUE INDEX "key_export_request_one_active_per_user"
  ON "key_export_request" ("userId")
  WHERE "status" IN ('NOTIFYING', 'PENDING_TIMELOCK', 'READY_TO_CLAIM');

-- ---------------------------------------------------------------------------------------------------------------
-- Invariants trigger: initial state, immutability, allowed transitions and the server-clock timelock.
-- Error messages start with a stable code the API maps to 403/409/410 (never 500).
-- ---------------------------------------------------------------------------------------------------------------
CREATE FUNCTION enforce_key_export_request_invariants() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  now_ts timestamptz := clock_timestamp();
BEGIN
  IF TG_OP = 'INSERT' THEN
    -- No direct insert of an unlocked, claimed or alerted export; and no backdated request.
    IF NEW."status" <> 'NOTIFYING'
       OR NEW."initialAlertSentAt" IS NOT NULL OR NEW."initialAlertMessageId" IS NOT NULL
       OR NEW."timelockReceiptPayload" IS NOT NULL OR NEW."timelockReceiptMac" IS NOT NULL
       OR NEW."claimedAt" IS NOT NULL OR NEW."cancelledAt" IS NOT NULL OR NEW."expiredAt" IS NOT NULL THEN
      RAISE EXCEPTION 'key_export_invalid_initial_state';
    END IF;
    IF NEW."requestedAt" < now_ts - interval '5 minutes' OR NEW."requestedAt" > now_ts + interval '5 minutes' THEN
      RAISE EXCEPTION 'key_export_invalid_request_time';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    IF EXISTS (SELECT 1 FROM "user" WHERE id = OLD."userId") THEN
      RAISE EXCEPTION 'key_export_append_only';
    END IF;
    RETURN OLD;
  END IF;

  -- Identity and request-time factors never change.
  IF NEW."id" <> OLD."id" OR NEW."userId" <> OLD."userId" OR NEW."keyId" <> OLD."keyId"
     OR NEW."assetType" <> OLD."assetType" OR NEW."keyAddress" <> OLD."keyAddress"
     OR NEW."requestFactor1" <> OLD."requestFactor1" OR NEW."requestFactor2" <> OLD."requestFactor2"
     OR NEW."requestSessionId" IS DISTINCT FROM OLD."requestSessionId" THEN
    RAISE EXCEPTION 'key_export_immutable';
  END IF;

  -- The timelock fields are written once, by the NOTIFYING -> PENDING_TIMELOCK step, and then frozen.
  IF NOT (OLD."status" = 'NOTIFYING' AND NEW."status" = 'PENDING_TIMELOCK') AND (
       NEW."requestedAt" <> OLD."requestedAt" OR NEW."unlockAt" <> OLD."unlockAt"
    OR NEW."claimExpiresAt" <> OLD."claimExpiresAt"
    OR NEW."timelockReceiptPayload" IS DISTINCT FROM OLD."timelockReceiptPayload"
    OR NEW."timelockReceiptMac" IS DISTINCT FROM OLD."timelockReceiptMac"
    OR NEW."initialAlertSentAt" IS DISTINCT FROM OLD."initialAlertSentAt"
    OR NEW."initialAlertMessageId" IS DISTINCT FROM OLD."initialAlertMessageId") THEN
    RAISE EXCEPTION 'key_export_immutable';
  END IF;

  -- Outcome fields are written once.
  IF (OLD."claimedAt" IS NOT NULL AND NEW."claimedAt" IS DISTINCT FROM OLD."claimedAt")
     OR (OLD."cancelledAt" IS NOT NULL AND NEW."cancelledAt" IS DISTINCT FROM OLD."cancelledAt")
     OR (OLD."cancelledReason" IS NOT NULL AND NEW."cancelledReason" IS DISTINCT FROM OLD."cancelledReason")
     OR (OLD."expiredAt" IS NOT NULL AND NEW."expiredAt" IS DISTINCT FROM OLD."expiredAt") THEN
    RAISE EXCEPTION 'key_export_immutable';
  END IF;

  IF NEW."status" <> OLD."status" THEN
    IF OLD."status" IN ('COMPLETED', 'CANCELLED', 'EXPIRED') THEN
      RAISE EXCEPTION 'key_export_terminal';
    END IF;
    IF OLD."status" = 'NOTIFYING' AND NEW."status" NOT IN ('PENDING_TIMELOCK', 'CANCELLED') THEN
      RAISE EXCEPTION 'key_export_alert_required';
    END IF;
    IF OLD."status" = 'READY_TO_CLAIM' AND NEW."status" = 'PENDING_TIMELOCK' THEN
      RAISE EXCEPTION 'key_export_invalid_transition';
    END IF;
  END IF;

  -- Two-step T+0 dispatch: the request time is the moment Resend accepted the alert, never earlier.
  IF OLD."status" = 'NOTIFYING' AND NEW."status" = 'PENDING_TIMELOCK' THEN
    IF NEW."initialAlertSentAt" IS NULL OR NEW."requestedAt" <> NEW."initialAlertSentAt"
       OR NEW."requestedAt" < OLD."requestedAt"
       OR NEW."initialAlertSentAt" < now_ts - interval '5 minutes'
       OR NEW."initialAlertSentAt" > now_ts + interval '5 minutes' THEN
      RAISE EXCEPTION 'key_export_invalid_request_time';
    END IF;
  END IF;

  -- The server clock must agree that 24 hours have passed since the alert went out, for unlock AND completion.
  IF NEW."status" IN ('READY_TO_CLAIM', 'COMPLETED') AND NEW."status" <> OLD."status" THEN
    IF OLD."initialAlertSentAt" IS NULL
       OR now_ts < GREATEST(OLD."unlockAt", OLD."initialAlertSentAt" + interval '24 hours') THEN
      RAISE EXCEPTION 'key_export_timelock_not_elapsed';
    END IF;
    IF now_ts >= OLD."claimExpiresAt" THEN
      RAISE EXCEPTION 'key_export_not_claimable';
    END IF;
  END IF;

  IF NEW."status" = 'EXPIRED' AND OLD."status" <> 'EXPIRED' AND now_ts < OLD."claimExpiresAt" THEN
    RAISE EXCEPTION 'key_export_not_expired';
  END IF;

  RETURN NEW;
END $$;

CREATE TRIGGER key_export_request_invariants
  BEFORE INSERT OR UPDATE OR DELETE ON "key_export_request"
  FOR EACH ROW EXECUTE FUNCTION enforce_key_export_request_invariants();

-- ---------------------------------------------------------------------------------------------------------------
-- key_export_audit_event is append-only: no UPDATE, and no DELETE while the account exists (account deletion
-- removes its rows through the cascade, after the account row is gone).
-- ---------------------------------------------------------------------------------------------------------------
CREATE FUNCTION refuse_key_export_audit_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'key_export_audit_append_only';
  END IF;
  IF EXISTS (SELECT 1 FROM "user" WHERE id = OLD."userId") THEN
    RAISE EXCEPTION 'key_export_audit_append_only';
  END IF;
  RETURN OLD;
END $$;

CREATE TRIGGER key_export_audit_event_append_only
  BEFORE UPDATE OR DELETE ON "key_export_audit_event"
  FOR EACH ROW EXECUTE FUNCTION refuse_key_export_audit_change();

-- ---------------------------------------------------------------------------------------------------------------
-- Auto-cancel: any change to what protects an export cancels the active one, in the same transaction, whatever
-- code path made the change (Better Auth's own passkey routes included). Skipped while an account is being
-- deleted (the account row is already gone), so the cascade never meets an UPDATE.
-- ---------------------------------------------------------------------------------------------------------------
CREATE FUNCTION key_export_cancel_active(p_user_id TEXT, p_key_id TEXT, p_reason TEXT, p_actor TEXT)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
  cancelled RECORD;
  now_ts timestamptz := clock_timestamp();
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "user" WHERE id = p_user_id) THEN
    RETURN;
  END IF;
  FOR cancelled IN
    UPDATE "key_export_request"
       SET "status" = 'CANCELLED', "cancelledAt" = now_ts, "cancelledReason" = p_reason, "updatedAt" = now_ts
     WHERE "userId" = p_user_id
       AND (p_key_id IS NULL OR "keyId" = p_key_id)
       AND "status" IN ('NOTIFYING', 'PENDING_TIMELOCK', 'READY_TO_CLAIM')
    RETURNING "id", "keyId"
  LOOP
    UPDATE "key_export_cancel_token" SET "consumedAt" = now_ts
     WHERE "exportId" = cancelled."id" AND "consumedAt" IS NULL;
    INSERT INTO "key_export_audit_event" ("id", "occurredAt", "userId", "exportId", "keyId", "eventType", "actor", "metadata")
    VALUES ('kea_' || md5(random()::text || clock_timestamp()::text || cancelled."id"), now_ts, p_user_id,
            cancelled."id", cancelled."keyId", 'CANCELLED', p_actor, jsonb_build_object('reason', p_reason));
  END LOOP;
END $$;

CREATE FUNCTION key_export_cancel_on_user_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD."lockedAt" IS NULL AND NEW."lockedAt" IS NOT NULL THEN
    PERFORM key_export_cancel_active(NEW."id", NULL, 'account_locked', 'system_lock');
  END IF;
  IF NEW."email" IS DISTINCT FROM OLD."email" THEN
    PERFORM key_export_cancel_active(NEW."id", NULL, 'security_factor_changed', 'factor_change');
  END IF;
  RETURN NULL;
END $$;

CREATE TRIGGER key_export_cancel_on_user_change
  AFTER UPDATE OF "lockedAt", "email" ON "user"
  FOR EACH ROW EXECUTE FUNCTION key_export_cancel_on_user_change();

CREATE FUNCTION key_export_cancel_on_passkey_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    PERFORM key_export_cancel_active(OLD."userId", NULL, 'security_factor_changed', 'factor_change');
  ELSIF OLD."countsForStepUp" AND NOT NEW."countsForStepUp" THEN
    PERFORM key_export_cancel_active(OLD."userId", NULL, 'security_factor_changed', 'factor_change');
  END IF;
  RETURN NULL;
END $$;

CREATE TRIGGER key_export_cancel_on_passkey_change
  AFTER DELETE OR UPDATE OF "countsForStepUp" ON "passkey"
  FOR EACH ROW EXECUTE FUNCTION key_export_cancel_on_passkey_change();

CREATE FUNCTION key_export_cancel_on_totp_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD."verifiedAt" IS NOT NULL THEN
      PERFORM key_export_cancel_active(OLD."userId", NULL, 'security_factor_changed', 'factor_change');
    END IF;
  ELSIF OLD."verifiedAt" IS NOT NULL AND (NEW."sealedSecret" IS DISTINCT FROM OLD."sealedSecret"
     OR NEW."verifiedAt" IS DISTINCT FROM OLD."verifiedAt") THEN
    PERFORM key_export_cancel_active(OLD."userId", NULL, 'security_factor_changed', 'factor_change');
  END IF;
  RETURN NULL;
END $$;

CREATE TRIGGER key_export_cancel_on_totp_change
  AFTER DELETE OR UPDATE OF "sealedSecret", "verifiedAt" ON "user_totp_factor"
  FOR EACH ROW EXECUTE FUNCTION key_export_cancel_on_totp_change();

CREATE FUNCTION key_export_cancel_on_key_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD."userId" IS NULL THEN
    RETURN NULL;
  END IF;
  IF TG_OP = 'DELETE' OR (OLD."archivedAt" IS NULL AND NEW."archivedAt" IS NOT NULL) THEN
    PERFORM key_export_cancel_active(OLD."userId", OLD."id", 'key_archived', 'key_change');
  END IF;
  RETURN NULL;
END $$;

CREATE TRIGGER key_export_cancel_on_key_change
  AFTER DELETE OR UPDATE OF "archivedAt" ON "ethereum_keys"
  FOR EACH ROW EXECUTE FUNCTION key_export_cancel_on_key_change();
