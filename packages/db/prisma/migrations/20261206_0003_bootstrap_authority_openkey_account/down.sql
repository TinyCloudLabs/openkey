-- Manual rollback for 20261206_0003_bootstrap_authority_openkey_account (Prisma does not run down files).
-- Also delete the row for this migration from "_prisma_migrations" if rolling back a deployed DB.
-- Rows OpenKey's account default made lose their stored authority (NULL: not first-party, so the background retry
-- does not read them), then the constraint of 20261125_0002 is restored, NOT VALID as there.
BEGIN;
SET LOCAL lock_timeout = '5s';
UPDATE "tinycloud_bootstrap_state" SET "authority" = NULL WHERE "authority" = 'openkey-account';
ALTER TABLE "tinycloud_bootstrap_state" DROP CONSTRAINT "tinycloud_bootstrap_state_authority_check";
ALTER TABLE "tinycloud_bootstrap_state" ADD CONSTRAINT "tinycloud_bootstrap_state_authority_check"
  CHECK ("authority" IS NULL OR "authority" IN (
    'first-party-origin',
    'first-party-client',
    'first-party-native-client',
    'approval-request',
    'device-approval',
    'delegate-link-local',
    'account-setup'
  )) NOT VALID;
COMMIT;
