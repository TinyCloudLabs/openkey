-- Manual rollback for 20261204_0001_mcp_connection (Prisma does not run down files).
-- Also delete the row for this migration from "_prisma_migrations" if rolling back a deployed DB.
-- ORDER MATTERS: roll the API image back FIRST, then run this file. The previous API does not know the table; it
-- ends connections with their sign-in again, which is fail-closed. The reverse fails open: with the table gone while
-- the new API still serves, token checks fail with 503, and Disconnect, "sign out other devices", Apple revocation and
-- the mailbox review all throw inside their transaction and roll back, so revocations do not take effect until the
-- old API is back. Do not roll the API forward again over a kept table: its leftover rows would bring back
-- connections that the old API had ended by deleting their sessions.
-- Connections that outlived their sign-in then end with it again, as before this migration.
DROP TABLE "mcp_connection";
