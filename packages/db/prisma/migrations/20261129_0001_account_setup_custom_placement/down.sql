-- Manual rollback for 20261129_0001_account_setup_custom_placement (Prisma does not run down files).
-- Also delete the row for this migration from "_prisma_migrations" if rolling back a deployed DB.
-- Own-node requests are deleted first (they are short-lived setup requests; a published record is on the registry,
-- not here), then the narrow constraint of 20261125_0001 is restored, NOT VALID.
BEGIN;
SET LOCAL lock_timeout = '5s';
DELETE FROM "account_setup_request" WHERE "placement" = 'custom';
ALTER TABLE "account_setup_request" DROP CONSTRAINT "account_setup_request_placement_check";
ALTER TABLE "account_setup_request" ADD CONSTRAINT "account_setup_request_placement_check"
  CHECK ("placement" IN ('tinycloud')) NOT VALID;
COMMIT;
