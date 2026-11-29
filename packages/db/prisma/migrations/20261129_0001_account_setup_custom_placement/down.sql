-- Manual rollback for 20261129_0001_account_setup_custom_placement (Prisma does not run down files).
-- Also delete the row for this migration from "_prisma_migrations" if rolling back a deployed DB.
-- Roll the code back first: the new code writes 'custom' rows, which the narrowed CHECK would refuse.
-- Own-node requests and requests whose session ended are deleted first (the old schema allows neither; a published
-- record is on the registry, not here). Then the "sessionId" foreign key of 20261125_0001 (NOT NULL, ON DELETE
-- CASCADE) and its narrow placement CHECK are restored, NOT VALID. SET NOT NULL scans the table under the lock.
BEGIN;
SET LOCAL lock_timeout = '5s';
DELETE FROM "account_setup_request" WHERE "placement" = 'custom' OR "sessionId" IS NULL;
ALTER TABLE "account_setup_request" DROP CONSTRAINT "account_setup_request_sessionId_fkey";
ALTER TABLE "account_setup_request" ALTER COLUMN "sessionId" SET NOT NULL;
ALTER TABLE "account_setup_request" ADD CONSTRAINT "account_setup_request_sessionId_fkey"
  FOREIGN KEY ("sessionId") REFERENCES "session"("id") ON DELETE CASCADE ON UPDATE CASCADE NOT VALID;
ALTER TABLE "account_setup_request" DROP CONSTRAINT "account_setup_request_placement_check";
ALTER TABLE "account_setup_request" ADD CONSTRAINT "account_setup_request_placement_check"
  CHECK ("placement" IN ('tinycloud')) NOT VALID;
COMMIT;
