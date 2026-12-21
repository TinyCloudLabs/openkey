-- Index for the "authorizationCodeId" column added in 20261206_0001_better_auth_1_7_oauth_schema. The provider (>= 1.7)
-- deletes the tokens issued for an authorization code when that code is presented again, by this column.
-- CONCURRENTLY: a plain CREATE INDEX blocks writes to "oauth_refresh_token" while it scans the table, and cannot run in a
-- transaction, so this migration holds this one statement and nothing else. If it is interrupted, Postgres leaves an
-- INVALID index of this name, and IF NOT EXISTS would then skip it: drop that index and run the migration again.
CREATE INDEX CONCURRENTLY IF NOT EXISTS "oauth_refresh_token_authorizationCodeId_idx" ON "oauth_refresh_token"("authorizationCodeId");
