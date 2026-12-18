-- Desktop approval step-up: an approval can be confirmed with an email code or a passkey on a phone or another
-- browser, bound to the exact request, and the user can choose to skip repeat checks for one app on one session.
--   * "user"."credentialEpoch" rises on every credential change, through the triggers below.
--   * "approval_step_up" holds one confirmation for one request (five minutes, consumed once).
--   * "approval_session_trust" holds the opted-in skip for (user, session, caller).
--   * "tinycloud_native_request"."approvalPasskeyMethod" records the new ways an approval was confirmed.
BEGIN;
SET LOCAL lock_timeout = '5s';

ALTER TABLE "user" ADD COLUMN "credentialEpoch" INTEGER NOT NULL DEFAULT 0;

CREATE TABLE "approval_step_up" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "sessionId" TEXT NOT NULL,
    "purpose" TEXT NOT NULL,
    "requestDigest" TEXT NOT NULL,
    "callerKey" TEXT NOT NULL,
    "callerLabel" TEXT,
    "summary" TEXT NOT NULL,
    "trustRequested" BOOLEAN NOT NULL DEFAULT false,
    "method" TEXT NOT NULL,
    "secretHash" TEXT,
    "challenge" TEXT,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "managedSigning" BOOLEAN NOT NULL DEFAULT false,
    "verifiedAt" TIMESTAMP(3),
    "consumedAt" TIMESTAMP(3),
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "approval_step_up_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "approval_step_up_method_check" CHECK ("method" IN ('email_code', 'cross_device_passkey')),
    CONSTRAINT "approval_step_up_status_check" CHECK ("status" IN ('pending', 'opened', 'verified', 'declined', 'consumed')),
    -- A cross-device step-up always has its link secret's hash; an email step-up never has one.
    CONSTRAINT "approval_step_up_secret_check" CHECK (("method" = 'cross_device_passkey') = ("secretHash" IS NOT NULL))
);

CREATE TABLE "approval_session_trust" (
    "id" UUID NOT NULL,
    "user_id" TEXT NOT NULL,
    "session_id" TEXT NOT NULL,
    "caller_key" TEXT NOT NULL,
    "caller_label" TEXT NOT NULL,
    "method" TEXT NOT NULL,
    "step_up_id" TEXT NOT NULL,
    "user_agent_hash" TEXT NOT NULL,
    "credential_epoch" INTEGER NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_used_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "idle_expires_at" TIMESTAMP(3) NOT NULL,
    "absolute_expires_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "approval_session_trust_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "approval_session_trust_method_check" CHECK ("method" IN ('email_code', 'cross_device_passkey')),
    -- Never longer than eight hours from the step-up, and the idle deadline never past the absolute one.
    CONSTRAINT "approval_session_trust_window_check" CHECK (
      "absolute_expires_at" <= "created_at" + INTERVAL '8 hours'
      AND "idle_expires_at" <= "absolute_expires_at"
    )
);

CREATE INDEX "approval_step_up_userId_createdAt_idx" ON "approval_step_up"("userId", "createdAt");
CREATE INDEX "approval_step_up_sessionId_idx" ON "approval_step_up"("sessionId");
CREATE UNIQUE INDEX "approval_session_trust_step_up_id_key" ON "approval_session_trust"("step_up_id");
CREATE INDEX "approval_session_trust_user_id_idx" ON "approval_session_trust"("user_id");
CREATE UNIQUE INDEX "approval_session_trust_session_id_caller_key_key" ON "approval_session_trust"("session_id", "caller_key");

ALTER TABLE "approval_step_up" ADD CONSTRAINT "approval_step_up_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "approval_step_up" ADD CONSTRAINT "approval_step_up_sessionId_fkey" FOREIGN KEY ("sessionId") REFERENCES "session"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "approval_session_trust" ADD CONSTRAINT "approval_session_trust_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "approval_session_trust" ADD CONSTRAINT "approval_session_trust_session_id_fkey" FOREIGN KEY ("session_id") REFERENCES "session"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "approval_session_trust" ADD CONSTRAINT "approval_session_trust_step_up_id_fkey" FOREIGN KEY ("step_up_id") REFERENCES "approval_step_up"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- The epoch rises on the account's own credential changes: email, approval setting, lock and reviewer hold.
CREATE FUNCTION openkey_user_credential_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."email" IS DISTINCT FROM OLD."email"
    OR NEW."passkeyApprovalMode" IS DISTINCT FROM OLD."passkeyApprovalMode"
    OR NEW."lockedAt" IS DISTINCT FROM OLD."lockedAt"
    OR NEW."reviewerHoldAt" IS DISTINCT FROM OLD."reviewerHoldAt" THEN
    NEW."credentialEpoch" := OLD."credentialEpoch" + 1;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER user_credential_epoch BEFORE UPDATE ON "user"
  FOR EACH ROW EXECUTE FUNCTION openkey_user_credential_epoch();

-- ... and on a passkey added, removed or changing whether it approves, and an authenticator app added, confirmed or
-- removed. A row removed with its account updates nothing.
CREATE FUNCTION openkey_bump_credential_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF TG_TABLE_NAME = 'passkey' THEN
      IF NEW."countsForStepUp" IS NOT DISTINCT FROM OLD."countsForStepUp" THEN RETURN NULL; END IF;
    ELSIF NEW."verifiedAt" IS NOT DISTINCT FROM OLD."verifiedAt" THEN
      RETURN NULL;
    END IF;
  END IF;
  UPDATE "user" SET "credentialEpoch" = "credentialEpoch" + 1
   WHERE "id" = (CASE WHEN TG_OP = 'DELETE' THEN OLD."userId" ELSE NEW."userId" END);
  RETURN NULL;
END $$;
CREATE TRIGGER passkey_credential_epoch AFTER INSERT OR DELETE OR UPDATE OF "countsForStepUp" ON "passkey"
  FOR EACH ROW EXECUTE FUNCTION openkey_bump_credential_epoch();
CREATE TRIGGER user_totp_factor_credential_epoch AFTER INSERT OR DELETE OR UPDATE OF "verifiedAt" ON "user_totp_factor"
  FOR EACH ROW EXECUTE FUNCTION openkey_bump_credential_epoch();

-- Rows written before this release may hold UNSUPPORTED_RUNTIME; it stays allowed for them. Not re-validated.
LOCK TABLE "tinycloud_native_request" IN ACCESS EXCLUSIVE MODE;
ALTER TABLE "tinycloud_native_request" DROP CONSTRAINT "tinycloud_native_request_approvalPasskeyMethod_check";
ALTER TABLE "tinycloud_native_request" ADD CONSTRAINT "tinycloud_native_request_approvalPasskeyMethod_check" CHECK (
  "approvalPasskeyMethod" IS NULL
  OR "approvalPasskeyMethod" IN (
    'NOT_REQUIRED', 'FLOW_PASSKEY', 'REQUEST_PASSKEY', 'UNSUPPORTED_RUNTIME',
    'SESSION_TRUST', 'EMAIL_CODE', 'CROSS_DEVICE_PASSKEY'
  )
) NOT VALID;
COMMIT;
