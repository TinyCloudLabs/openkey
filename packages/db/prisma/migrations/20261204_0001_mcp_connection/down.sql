-- Manual rollback for 20261204_0001_mcp_connection (Prisma does not run down files).
-- Also delete the row for this migration from "_prisma_migrations" if rolling back a deployed DB.
-- Connections that outlived their sign-in then end with it again, as before this migration.
DROP TABLE "mcp_connection";
