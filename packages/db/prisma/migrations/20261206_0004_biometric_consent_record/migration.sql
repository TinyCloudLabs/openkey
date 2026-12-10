-- TC-4605: append-only ledger of biometric consent events (release, delegation, withdrawal, template purge).
-- Additive: a new table only; the previous API image is unaffected.

-- CreateTable
CREATE TABLE "biometric_consent_record" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "eventType" TEXT NOT NULL,
    "purpose" TEXT NOT NULL,
    "biometricType" TEXT NOT NULL,
    "ageVerified18Plus" BOOLEAN NOT NULL,
    "policyVersion" TEXT NOT NULL,
    "copySha256" TEXT NOT NULL,
    "signatureMethod" TEXT NOT NULL,
    "surface" TEXT NOT NULL,
    "appVersion" TEXT NOT NULL,
    "requestOrigin" TEXT,
    "processingSurface" TEXT NOT NULL,
    "modelId" TEXT,
    "requesterDid" TEXT,
    "requesterName" TEXT,
    "requesterLegalEntity" TEXT,
    "delegationCid" TEXT,
    "expiresAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "biometric_consent_record_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "biometric_consent_record_userId_createdAt_idx" ON "biometric_consent_record"("userId", "createdAt");

-- AddForeignKey
ALTER TABLE "biometric_consent_record" ADD CONSTRAINT "biometric_consent_record_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Structural guards: only the known vocabularies, and a release is only ever recorded with the 18+ attestation.
ALTER TABLE "biometric_consent_record"
  ADD CONSTRAINT "biometric_consent_record_event_type_check"
    CHECK ("eventType" IN ('release_granted', 'delegation_granted', 'delegation_revoked', 'consent_withdrawn', 'template_purged')),
  ADD CONSTRAINT "biometric_consent_record_purpose_check"
    CHECK ("purpose" IN ('voiceprint_self', 'voiceprint_peer_match', 'voiceprint_app_match')),
  ADD CONSTRAINT "biometric_consent_record_biometric_type_check"
    CHECK ("biometricType" IN ('voiceprint')),
  ADD CONSTRAINT "biometric_consent_record_copy_sha256_check"
    CHECK ("copySha256" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "biometric_consent_record_release_age_check"
    CHECK ("eventType" <> 'release_granted' OR "ageVerified18Plus");

-- The ledger order is the database's: every insert is stamped with the server clock, never a supplied time.
CREATE FUNCTION stamp_biometric_consent_record() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW."createdAt" := clock_timestamp();
  RETURN NEW;
END $$;

CREATE TRIGGER biometric_consent_record_stamp
  BEFORE INSERT ON "biometric_consent_record"
  FOR EACH ROW EXECUTE FUNCTION stamp_biometric_consent_record();

-- Append-only: no UPDATE, and no DELETE while the account exists (account deletion removes its rows through the
-- cascade above, after the account row is gone). TRUNCATE is not covered.
CREATE FUNCTION refuse_biometric_consent_record_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'biometric_consent_record_append_only';
  END IF;
  IF EXISTS (SELECT 1 FROM "user" WHERE id = OLD."userId") THEN
    RAISE EXCEPTION 'biometric_consent_record_append_only';
  END IF;
  RETURN OLD;
END $$;

CREATE TRIGGER biometric_consent_record_append_only
  BEFORE UPDATE OR DELETE ON "biometric_consent_record"
  FOR EACH ROW EXECUTE FUNCTION refuse_biometric_consent_record_change();
