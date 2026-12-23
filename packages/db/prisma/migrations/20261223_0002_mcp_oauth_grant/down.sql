-- Rollback order: roll the API image back first, then drop the table.
DROP TABLE IF EXISTS "mcp_oauth_grant";
