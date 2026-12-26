-- Single-approval OAuth bootstrap delegation for hosted MCP servers (TC-2170).
-- Additive: creates `mcp_oauth_grant` and a trigger on `mcp_connection`; no column or row of an existing table changes.
-- "sessionId" is the approving web session, as in `mcp_connection`, and deliberately not a foreign key. "expiresAt" is
-- never later than the connection's own end.
CREATE TABLE "mcp_oauth_grant" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "sessionId" TEXT NOT NULL,
    "resource" TEXT NOT NULL,
    "sessionDid" TEXT NOT NULL,
    "ownerDid" TEXT NOT NULL,
    "delegation" JSONB NOT NULL,
    "renewal" JSONB,
    "approvedAt" TIMESTAMP(3) NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "mcp_oauth_grant_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "mcp_oauth_grant_userId_clientId_resource_key"
    ON "mcp_oauth_grant"("userId", "clientId", "resource");

CREATE INDEX "mcp_oauth_grant_userId_clientId_idx"
    ON "mcp_oauth_grant"("userId", "clientId");

ALTER TABLE "mcp_oauth_grant"
    ADD CONSTRAINT "mcp_oauth_grant_userId_fkey"
    FOREIGN KEY ("userId") REFERENCES "user"("id")
    ON DELETE CASCADE ON UPDATE CASCADE;

-- A grant ends with the connection it was approved in: whatever removes the connection's row removes the grant.
CREATE FUNCTION openkey_end_mcp_oauth_grant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM "mcp_oauth_grant"
   WHERE "userId" = OLD."userId" AND "clientId" = OLD."clientId" AND "sessionId" = OLD."sessionId";
  RETURN NULL;
END $$;
CREATE TRIGGER mcp_connection_ends_oauth_grant AFTER DELETE ON "mcp_connection"
  FOR EACH ROW EXECUTE FUNCTION openkey_end_mcp_oauth_grant();
