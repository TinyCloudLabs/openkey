-- Space registration request table for /widget/space-register. Mirrors account_setup_request so own-node
-- bootstrap preferences on account_setup_request are unaffected. Additive table with bounded lock wait.
BEGIN;
SET LOCAL lock_timeout = '5s';

CREATE TABLE "space_registration_request" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "sessionId" TEXT,
    "keyId" TEXT NOT NULL,
    "spaceName" TEXT NOT NULL,
    "chainId" INTEGER NOT NULL,
    "requestOrigin" TEXT,
    "placement" TEXT NOT NULL,
    "nodeUrl" TEXT NOT NULL,
    "nodeDid" TEXT NOT NULL,
    "targetSequence" INTEGER NOT NULL,
    "payload" TEXT NOT NULL,
    "payloadDigest" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "approvingAt" TIMESTAMP(3),
    "consumedAt" TIMESTAMP(3),
    "supersededAt" TIMESTAMP(3),
    "publishingAt" TIMESTAMP(3),
    "outcome" TEXT,
    "failureCode" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "space_registration_request_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "space_registration_request_chain_check" CHECK ("chainId" = 1),
    CONSTRAINT "space_registration_request_placement_check" CHECK ("placement" IN ('tinycloud', 'custom')),
    CONSTRAINT "space_registration_request_target_sequence_check" CHECK ("targetSequence" >= 0),
    CONSTRAINT "space_registration_request_outcome_check" CHECK ("outcome" IS NULL OR "outcome" IN ('pending', 'published', 'present', 'failed'))
);

CREATE INDEX "space_registration_request_userId_keyId_idx" ON "space_registration_request"("userId", "keyId");
CREATE INDEX "space_registration_request_sessionId_idx" ON "space_registration_request"("sessionId");
CREATE INDEX "space_registration_request_keyId_idx" ON "space_registration_request"("keyId");
CREATE INDEX "space_registration_request_expiresAt_idx" ON "space_registration_request"("expiresAt");

ALTER TABLE "space_registration_request" ADD CONSTRAINT "space_registration_request_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "space_registration_request" ADD CONSTRAINT "space_registration_request_sessionId_fkey" FOREIGN KEY ("sessionId") REFERENCES "session"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "space_registration_request" ADD CONSTRAINT "space_registration_request_keyId_fkey" FOREIGN KEY ("keyId") REFERENCES "ethereum_keys"("id") ON DELETE CASCADE ON UPDATE CASCADE;

COMMIT;
