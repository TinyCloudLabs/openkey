-- Reverts 20261130_0001_native_approval_passkey_unsupported_runtime.
BEGIN;
SET LOCAL lock_timeout = '5s';
LOCK TABLE "tinycloud_native_request" IN ACCESS EXCLUSIVE MODE;
UPDATE "tinycloud_native_request"
  SET "approvalPasskeyMethod" = 'NOT_REQUIRED'
  WHERE "approvalPasskeyMethod" = 'UNSUPPORTED_RUNTIME';
ALTER TABLE "tinycloud_native_request" DROP CONSTRAINT "tinycloud_native_request_approvalPasskeyMethod_check";
ALTER TABLE "tinycloud_native_request" ADD CONSTRAINT "tinycloud_native_request_approvalPasskeyMethod_check" CHECK (
  "approvalPasskeyMethod" IS NULL
  OR "approvalPasskeyMethod" IN ('NOT_REQUIRED', 'FLOW_PASSKEY', 'REQUEST_PASSKEY')
) NOT VALID;
COMMIT;
