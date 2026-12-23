-- Single-approval OAuth bootstrap delegation for hosted MCP servers (TC-2170).
-- Additive: creates `mcp_oauth_grant` with no modifications to existing tables.
CREATE TABLE "mcp_oauth_grant" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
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
