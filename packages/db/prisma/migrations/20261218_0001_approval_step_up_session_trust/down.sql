-- Manual rollback for 20261218_0001_approval_step_up_session_trust (Prisma does not run down files).
-- Also delete the row for this migration from "_prisma_migrations" if rolling back a deployed DB.
-- Rows recorded with SESSION_TRUST, EMAIL_CODE or CROSS_DEVICE_PASSKEY are kept; the restored CHECK is NOT VALID,
-- so it does not re-check them.
BEGIN;
SET LOCAL lock_timeout = '5s';
LOCK TABLE "tinycloud_native_request" IN ACCESS EXCLUSIVE MODE;
ALTER TABLE "tinycloud_native_request" DROP CONSTRAINT "tinycloud_native_request_approvalPasskeyMethod_check";
ALTER TABLE "tinycloud_native_request" ADD CONSTRAINT "tinycloud_native_request_approvalPasskeyMethod_check" CHECK (
  "approvalPasskeyMethod" IS NULL
  OR "approvalPasskeyMethod" IN ('NOT_REQUIRED', 'FLOW_PASSKEY', 'REQUEST_PASSKEY', 'UNSUPPORTED_RUNTIME')
) NOT VALID;
DROP TRIGGER IF EXISTS user_totp_factor_credential_epoch ON "user_totp_factor";
DROP TRIGGER IF EXISTS passkey_credential_epoch ON "passkey";
DROP TRIGGER IF EXISTS user_credential_epoch ON "user";
DROP FUNCTION IF EXISTS openkey_bump_credential_epoch();
DROP FUNCTION IF EXISTS openkey_user_credential_epoch();
DROP TABLE IF EXISTS "approval_session_trust";
DROP TABLE IF EXISTS "approval_step_up";
ALTER TABLE "user" DROP COLUMN IF EXISTS "credentialEpoch";
COMMIT;
