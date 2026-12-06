-- Additive schema additions required by better-auth / @better-auth/oauth-provider 1.7 (TC-3442).
-- All new columns are nullable or carry defaults; no existing data or constraints are altered.

ALTER TABLE "jwks"
  ADD COLUMN "expiresAt" TIMESTAMP(3),
  ADD COLUMN "alg" TEXT,
  ADD COLUMN "crv" TEXT;

ALTER TABLE "oauth_client"
  ADD COLUMN "clientDiscoveryId" TEXT,
  ADD COLUMN "subjectType" TEXT,
  ADD COLUMN "clientCredentialsScopes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "postLogoutRedirectUris" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "backchannelLogoutUri" TEXT,
  ADD COLUMN "backchannelLogoutSessionRequired" BOOLEAN,
  ADD COLUMN "applicationType" TEXT,
  ADD COLUMN "jwks" TEXT,
  ADD COLUMN "jwksUri" TEXT,
  ADD COLUMN "requirePKCE" BOOLEAN,
  ADD COLUMN "dpopBoundAccessTokens" BOOLEAN DEFAULT false;

ALTER TABLE "oauth_access_token"
  ADD COLUMN "authorizationCodeId" TEXT,
  ADD COLUMN "resources" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "requestedUserInfoClaims" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "revoked" TIMESTAMP(3),
  ADD COLUMN "confirmation" JSONB;

ALTER TABLE "oauth_refresh_token"
  ADD COLUMN "authorizationCodeId" TEXT,
  ADD COLUMN "resources" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "requestedUserInfoClaims" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "rotatedAt" TIMESTAMP(3),
  ADD COLUMN "rotationReplayResponse" TEXT,
  ADD COLUMN "rotationReplayExpiresAt" TIMESTAMP(3),
  ADD COLUMN "confirmation" JSONB;

ALTER TABLE "oauth_consent"
  ADD COLUMN "resources" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "requestedUserInfoClaims" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

CREATE TABLE "oauth_resource" (
  "id" TEXT NOT NULL,
  "identifier" TEXT NOT NULL,
  "name" TEXT NOT NULL,
  "accessTokenTtl" INTEGER,
  "refreshTokenTtl" INTEGER,
  "signingAlgorithm" TEXT,
  "signingKeyId" TEXT,
  "allowedScopes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "customClaims" JSONB,
  "dpopBoundAccessTokensRequired" BOOLEAN DEFAULT false,
  "disabled" BOOLEAN DEFAULT false,
  "createdAt" TIMESTAMP(3) DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3),
  "policyVersion" INTEGER DEFAULT 1,
  "metadata" JSONB,

  CONSTRAINT "oauth_resource_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "oauth_resource_identifier_key" ON "oauth_resource"("identifier");

CREATE TABLE "oauth_client_resource" (
  "id" TEXT NOT NULL,
  "clientId" TEXT NOT NULL,
  "resourceId" TEXT NOT NULL,
  "metadata" JSONB,
  "createdAt" TIMESTAMP(3) DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "oauth_client_resource_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "oauth_client_resource_clientId_idx" ON "oauth_client_resource"("clientId");
CREATE INDEX "oauth_client_resource_resourceId_idx" ON "oauth_client_resource"("resourceId");

ALTER TABLE "oauth_client_resource"
  ADD CONSTRAINT "oauth_client_resource_clientId_fkey"
  FOREIGN KEY ("clientId") REFERENCES "oauth_client"("clientId") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "oauth_client_resource"
  ADD CONSTRAINT "oauth_client_resource_resourceId_fkey"
  FOREIGN KEY ("resourceId") REFERENCES "oauth_resource"("identifier") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "oauth_client_assertion" (
  "id" TEXT NOT NULL,
  "expiresAt" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "oauth_client_assertion_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "oauth_client_assertion_expiresAt_idx" ON "oauth_client_assertion"("expiresAt");
