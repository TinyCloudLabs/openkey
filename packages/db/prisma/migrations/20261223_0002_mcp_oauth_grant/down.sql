-- Manual rollback for 20261223_0002_mcp_oauth_grant (Prisma does not run down files).
-- Not needed to roll the API back: the previous API works with the table and trigger in place, and the trigger keeps
-- removing each grant with its connection. Roll the API image back FIRST; a serving API that knows the table needs it.
-- Also delete the row for this migration from "_prisma_migrations" if rolling back a deployed DB.
BEGIN;
SET LOCAL lock_timeout = '5s';
DROP TRIGGER IF EXISTS mcp_connection_ends_oauth_grant ON "mcp_connection";
DROP FUNCTION IF EXISTS openkey_end_mcp_oauth_grant();
DROP TABLE IF EXISTS "mcp_oauth_grant";
COMMIT;
