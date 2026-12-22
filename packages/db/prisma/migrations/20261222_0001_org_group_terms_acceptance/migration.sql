BEGIN;

-- Record the Terms of Service version accepted when creating a group or accepting a group admin invite. Additive only.
ALTER TABLE "org_key_registrations"
  ADD COLUMN "termsVersion" TEXT,
  ADD COLUMN "termsTextSha256" TEXT,
  ADD COLUMN "termsAcceptedAt" TIMESTAMP(3);

ALTER TABLE "key_grants"
  ADD COLUMN "termsVersion" TEXT,
  ADD COLUMN "termsTextSha256" TEXT,
  ADD COLUMN "termsAcceptedAt" TIMESTAMP(3);

COMMIT;
