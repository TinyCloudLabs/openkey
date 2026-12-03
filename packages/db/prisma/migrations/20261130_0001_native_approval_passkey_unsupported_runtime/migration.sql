-- Intentional behavior: when the client runtime does not support WebAuthn passkeys
-- (such as Electron or embedded desktop webviews), authorization approvals proceed
-- using the authenticated session without an extra passkey prompt and record
-- `UNSUPPORTED_RUNTIME` in `approvalPasskeyMethod`.
-- Replaces the CHECK constraint without scanning existing rows (NOT VALID).
BEGIN;
SET LOCAL lock_timeout = '5s';
LOCK TABLE "tinycloud_native_request" IN ACCESS EXCLUSIVE MODE;
ALTER TABLE "tinycloud_native_request" DROP CONSTRAINT "tinycloud_native_request_approvalPasskeyMethod_check";
ALTER TABLE "tinycloud_native_request" ADD CONSTRAINT "tinycloud_native_request_approvalPasskeyMethod_check" CHECK (
  "approvalPasskeyMethod" IS NULL
  OR "approvalPasskeyMethod" IN ('NOT_REQUIRED', 'FLOW_PASSKEY', 'REQUEST_PASSKEY', 'UNSUPPORTED_RUNTIME')
) NOT VALID;
COMMIT;
