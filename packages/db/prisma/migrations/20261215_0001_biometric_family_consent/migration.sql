-- No memberships, legacy grants or pending invites are populated by this migration.
CREATE TABLE "biometric_family_member" (
  "id" TEXT NOT NULL DEFAULT (gen_random_uuid())::text,
  "clientId" TEXT NOT NULL,
  "kind" TEXT NOT NULL CHECK ("kind" IN ('web', 'native')),
  CONSTRAINT "biometric_family_member_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "biometric_family_member_clientId_fkey" FOREIGN KEY ("clientId")
    REFERENCES "oauth_client"("clientId") ON DELETE CASCADE ON UPDATE RESTRICT
);
CREATE UNIQUE INDEX "biometric_family_member_clientId_key" ON "biometric_family_member"("clientId");

-- A move must be a removal and a new membership. Never recycle a previous consent's incarnation.
CREATE FUNCTION stamp_biometric_family_member() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN RAISE EXCEPTION 'replace_biometric_family_membership'; END IF;
  NEW."id" := gen_random_uuid()::text;
  RETURN NEW;
END $$;
CREATE TRIGGER biometric_family_member_stamp BEFORE INSERT OR UPDATE ON "biometric_family_member"
  FOR EACH ROW EXECUTE FUNCTION stamp_biometric_family_member();

ALTER TABLE "biometric_consent_record"
  ADD COLUMN "familyRequesterId" TEXT,
  ADD COLUMN "familyConsent" JSONB,
  ADD CONSTRAINT "biometric_family_match_only" CHECK (
    ("familyRequesterId" IS NULL AND "familyConsent" IS NULL) OR
    ("familyRequesterId" IS NOT NULL AND "familyConsent" IS NOT NULL AND
     "requesterUserId" IS NULL AND "requesterClientId" IS NOT NULL AND "requesterOrigin" IS NULL AND
     "eventType" = 'delegation_granted' AND "purpose" = 'voiceprint_peer_match' AND
     "processingSurface" = 'attested_tee' AND "delegationCid" IS NOT NULL AND "expiresAt" IS NOT NULL AND
     "grantedActions" IS NOT DISTINCT FROM ARRAY['match']::text[] AND
     ("familyConsent"->>'scope') IS NOT DISTINCT FROM 'tinycloud-one/v1')
  ) NOT VALID;
ALTER TABLE "biometric_consent_record" VALIDATE CONSTRAINT "biometric_family_match_only";
CREATE INDEX "biometric_consent_record_familyRequesterId_eventType_idx"
  ON "biometric_consent_record"("familyRequesterId", "eventType");
