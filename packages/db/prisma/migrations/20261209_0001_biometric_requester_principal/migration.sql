-- Consent-link delegations name the OpenKey account (and OAuth client, when one created the link) they were granted
-- to, and the ledger records when a voiceprint template was stored.
-- Additive: two nullable columns on the biometric ledger and a wider event vocabulary; no other table is touched.

-- AlterTable
ALTER TABLE "biometric_consent_record" ADD COLUMN "requesterUserId" TEXT;
ALTER TABLE "biometric_consent_record" ADD COLUMN "requesterClientId" TEXT;

-- Widen the event vocabulary: every value allowed before is still allowed.
ALTER TABLE "biometric_consent_record" DROP CONSTRAINT "biometric_consent_record_event_type_check";
ALTER TABLE "biometric_consent_record"
  ADD CONSTRAINT "biometric_consent_record_event_type_check"
    CHECK ("eventType" IN ('release_granted', 'template_stored', 'delegation_granted', 'delegation_revoked', 'consent_withdrawn', 'template_purged'));

-- CreateIndex
CREATE INDEX "biometric_consent_record_delegationCid_idx" ON "biometric_consent_record"("delegationCid");
