BEGIN;

LOCK TABLE "user" IN SHARE ROW EXCLUSIVE MODE;

-- Path B server-held organization registration intents. Additive only.
CREATE TABLE "org_registration_intents" (
    "registrationId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "nonce" TEXT NOT NULL,
    "handle" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "intentJws" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "org_registration_intents_pkey" PRIMARY KEY ("registrationId"),
    CONSTRAINT "org_registration_intents_userId_fkey"
        FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX "org_registration_intents_userId_createdAt_idx"
    ON "org_registration_intents"("userId", "createdAt");

CREATE INDEX "org_registration_intents_expiresAt_idx"
    ON "org_registration_intents"("expiresAt");

COMMIT;
