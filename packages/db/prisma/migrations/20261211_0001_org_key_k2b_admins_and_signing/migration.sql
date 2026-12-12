BEGIN;

-- Every lock this migration needs, taken up front in the application's order
-- (user, ethereum_keys, key_grants, org_keys, org_key_sign_challenges,
-- org_key_registrations).
LOCK TABLE "user" IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE "ethereum_keys", "key_grants" IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE "org_keys", "org_key_sign_challenges" IN ACCESS EXCLUSIVE MODE;
LOCK TABLE "org_key_registrations" IN SHARE MODE;

-- K2b: org key metadata (handle for issuer slug / paid vanity subdomain, tier
-- free|paid), signing challenge origin binding, and single-use expiring admin
-- invites with fresh-passkey challenges. Additive only.
ALTER TABLE "org_keys"
    ADD COLUMN "handle" TEXT,
    ADD COLUMN "tier" TEXT NOT NULL DEFAULT 'free';

ALTER TABLE "org_keys"
    ADD CONSTRAINT "org_keys_tier_check" CHECK ("tier" IN ('free', 'paid'));

UPDATE "org_keys" AS ok
SET "handle" = reg."handle"
FROM "org_key_registrations" AS reg
WHERE ok."keyId" = reg."keyId" AND ok."handle" IS NULL;

ALTER TABLE "org_key_sign_challenges"
    ADD COLUMN "origin" TEXT;

CREATE TABLE "org_key_invites" (
    "id" TEXT NOT NULL,
    "grantId" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "consumedByUserId" TEXT,
    "assertionHash" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "org_key_invites_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "org_key_invites_consumption_check" CHECK (
        ("consumedAt" IS NULL AND "consumedByUserId" IS NULL AND "assertionHash" IS NULL)
        OR ("consumedAt" IS NOT NULL AND "consumedByUserId" IS NOT NULL AND "assertionHash" IS NOT NULL)
    )
);

CREATE UNIQUE INDEX "org_key_invites_grantId_key" ON "org_key_invites"("grantId");
CREATE UNIQUE INDEX "org_key_invites_tokenHash_key" ON "org_key_invites"("tokenHash");
CREATE UNIQUE INDEX "org_key_invites_assertionHash_key" ON "org_key_invites"("assertionHash");
CREATE INDEX "org_key_invites_keyId_idx" ON "org_key_invites"("keyId");

ALTER TABLE "org_key_invites"
    ADD CONSTRAINT "org_key_invites_grantId_fkey"
    FOREIGN KEY ("grantId") REFERENCES "key_grants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "org_key_invites"
    ADD CONSTRAINT "org_key_invites_keyId_fkey"
    FOREIGN KEY ("keyId") REFERENCES "ethereum_keys"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

CREATE TABLE "org_key_invite_challenges" (
    "id" TEXT NOT NULL,
    "inviteId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "nonce" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "org_key_invite_challenges_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "org_key_invite_challenges_nonce_key" ON "org_key_invite_challenges"("nonce");
CREATE INDEX "org_key_invite_challenges_inviteId_idx" ON "org_key_invite_challenges"("inviteId");
CREATE INDEX "org_key_invite_challenges_userId_idx" ON "org_key_invite_challenges"("userId");

ALTER TABLE "org_key_invite_challenges"
    ADD CONSTRAINT "org_key_invite_challenges_inviteId_fkey"
    FOREIGN KEY ("inviteId") REFERENCES "org_key_invites"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "org_key_invite_challenges"
    ADD CONSTRAINT "org_key_invite_challenges_userId_fkey"
    FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;

COMMIT;
