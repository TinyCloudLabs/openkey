BEGIN;

ALTER TABLE "org_key_registrations"
  DROP COLUMN IF EXISTS "termsAcceptedAt",
  DROP COLUMN IF EXISTS "termsTextSha256",
  DROP COLUMN IF EXISTS "termsVersion";

ALTER TABLE "key_grants"
  DROP COLUMN IF EXISTS "termsAcceptedAt",
  DROP COLUMN IF EXISTS "termsTextSha256",
  DROP COLUMN IF EXISTS "termsVersion";

COMMIT;
