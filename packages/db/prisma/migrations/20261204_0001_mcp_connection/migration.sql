-- An MCP app's connection outlives the web sign-in that approved it (signing out of OpenKey no longer ends it).
-- Additive: one new table and an INSERT that copies from existing rows. No column is dropped or changed and no row
-- is deleted or updated. Every token of a connection carries the approving session's id (`sid`); this table holds
-- what that id stands for after the session row is gone: the user, the client, the approving session's createdAt
-- ("approvedAt") and the end of the 30-day limit ("expiresAt" = approvedAt + 30 days, the same
-- WEB_SESSION_ABSOLUTE_CAP_SECONDS as a web session). "sessionId" is deliberately not a foreign key.
CREATE TABLE "mcp_connection" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "sessionId" TEXT NOT NULL,
    "approvedAt" TIMESTAMP(3) NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "mcp_connection_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "mcp_connection_sessionId_clientId_key" ON "mcp_connection"("sessionId", "clientId");
CREATE INDEX "mcp_connection_userId_clientId_idx" ON "mcp_connection"("userId", "clientId");

ALTER TABLE "mcp_connection" ADD CONSTRAINT "mcp_connection_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Connections made before this migration keep working on the bound they already had. A live refresh token that
-- carries tinycloud:mcp, whose approving session is still live, inside its 30 days, on an account that is not
-- locked, held or an app-review account, becomes a connection anchored to that session's createdAt. A connection
-- whose session is already gone is not recreated: it ended at its sign-out and stays ended until the user connects
-- again. The id is the MD5 of the pair, a unique string with no extension needed. The columns are timestamps without a
-- time zone that hold UTC (as Prisma writes them), so "now" is taken in UTC and the filters do not drift with the
-- database's time zone.
INSERT INTO "mcp_connection" ("id", "userId", "clientId", "sessionId", "approvedAt", "expiresAt", "createdAt")
SELECT DISTINCT ON (r."sessionId", r."clientId")
    md5(r."sessionId" || ':' || r."clientId"),
    r."userId",
    r."clientId",
    r."sessionId",
    s."createdAt",
    s."createdAt" + make_interval(secs => 2592000),
    timezone('UTC', now())
FROM "oauth_refresh_token" r
JOIN "session" s ON s."id" = r."sessionId" AND s."userId" = r."userId"
JOIN "user" u ON u."id" = r."userId"
WHERE r."sessionId" IS NOT NULL
  AND r."revoked" IS NULL
  AND r."expiresAt" > timezone('UTC', now())
  AND 'tinycloud:mcp' = ANY (r."scopes")
  AND s."expiresAt" > timezone('UTC', now())
  AND s."createdAt" + make_interval(secs => 2592000) > timezone('UTC', now())
  AND s."reviewerEpoch" IS NULL
  AND u."lockedAt" IS NULL
  AND u."reviewerHoldAt" IS NULL
  AND NOT EXISTS (SELECT 1 FROM "reviewer_account" b WHERE b."userId" = r."userId")
  AND EXISTS (SELECT 1 FROM "oauth_consent" c WHERE c."userId" = r."userId" AND c."clientId" = r."clientId" AND 'tinycloud:mcp' = ANY (c."scopes"))
ORDER BY r."sessionId", r."clientId"
ON CONFLICT DO NOTHING;
