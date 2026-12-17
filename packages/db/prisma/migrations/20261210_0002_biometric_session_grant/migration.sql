-- Biometric grants made at sign-in name the site origin and the session key they were granted to, and the actions
-- they carry (match, enroll), and the site's stated terms the person agreed to (purpose, retention, no export, no
-- stored audio, duration). A grant that may enroll records its own purpose.
-- Additive: three nullable columns on the biometric ledger and a wider purpose vocabulary; no other table is touched.

-- AlterTable
ALTER TABLE "biometric_consent_record" ADD COLUMN "requesterOrigin" TEXT;
ALTER TABLE "biometric_consent_record" ADD COLUMN "grantedActions" TEXT[];
ALTER TABLE "biometric_consent_record" ADD COLUMN "requesterTerms" JSONB;

-- Widen the purpose vocabulary: every value allowed before is still allowed.
-- Added NOT VALID and validated separately, so the check of existing rows does not hold a write lock.
ALTER TABLE "biometric_consent_record" DROP CONSTRAINT IF EXISTS "biometric_consent_record_purpose_check";
ALTER TABLE "biometric_consent_record"
  ADD CONSTRAINT "biometric_consent_record_purpose_check"
    CHECK ("purpose" IN ('voiceprint_self', 'voiceprint_peer_match', 'voiceprint_app_match', 'voiceprint_app_enroll')) NOT VALID;
ALTER TABLE "biometric_consent_record" VALIDATE CONSTRAINT "biometric_consent_record_purpose_check";
