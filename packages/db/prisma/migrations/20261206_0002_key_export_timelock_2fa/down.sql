-- Reverts 20261206_0002_key_export_timelock_2fa. Drops every export request, cancel token, audit event and TOTP
-- factor: run only before any export exists, or after their audit trail has been kept elsewhere.
DROP TRIGGER IF EXISTS key_export_cancel_on_key_change ON "ethereum_keys";
DROP TRIGGER IF EXISTS key_export_cancel_on_totp_change ON "user_totp_factor";
DROP TRIGGER IF EXISTS key_export_cancel_on_passkey_change ON "passkey";
DROP TRIGGER IF EXISTS key_export_cancel_on_user_change ON "user";
DROP FUNCTION IF EXISTS key_export_cancel_on_key_change();
DROP FUNCTION IF EXISTS key_export_cancel_on_totp_change();
DROP FUNCTION IF EXISTS key_export_cancel_on_passkey_change();
DROP FUNCTION IF EXISTS key_export_cancel_on_user_change();
DROP TABLE IF EXISTS "key_export_cancel_token";
DROP TABLE IF EXISTS "key_export_audit_event";
DROP TABLE IF EXISTS "key_export_request";
DROP TABLE IF EXISTS "user_totp_factor";
DROP FUNCTION IF EXISTS key_export_cancel_active(TEXT, TEXT, TEXT, TEXT);
DROP FUNCTION IF EXISTS refuse_key_export_audit_change();
DROP FUNCTION IF EXISTS enforce_key_export_request_invariants();
ALTER TABLE "ethereum_keys" DROP COLUMN IF EXISTS "lastExportedAt", DROP COLUMN IF EXISTS "exportCount";
