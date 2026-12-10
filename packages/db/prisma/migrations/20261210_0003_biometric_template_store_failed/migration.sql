-- The ledger records a voiceprint template write that did not complete (`template_store_failed`), once the template
-- is erased from its node, so the ledger no longer shows a template as stored.
-- Additive: a wider event vocabulary; every value allowed before is still allowed. No other table is touched.
-- Added NOT VALID and validated separately, so the check of existing rows does not hold a write lock.
ALTER TABLE "biometric_consent_record" DROP CONSTRAINT IF EXISTS "biometric_consent_record_event_type_check";
ALTER TABLE "biometric_consent_record"
  ADD CONSTRAINT "biometric_consent_record_event_type_check"
    CHECK ("eventType" IN ('release_granted', 'template_stored', 'delegation_granted', 'delegation_revoked', 'consent_withdrawn', 'template_purged', 'template_store_failed')) NOT VALID;
ALTER TABLE "biometric_consent_record" VALIDATE CONSTRAINT "biometric_consent_record_event_type_check";
