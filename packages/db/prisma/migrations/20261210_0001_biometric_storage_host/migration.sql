-- The ledger records which TinyCloud node holds a stored voiceprint template, and the node's answer when it was
-- deleted (TC-4649).
-- Additive: two nullable columns on the biometric ledger; no other table is touched. Rows written before this
-- migration have no node recorded and mean TinyCloud's configured node.

-- AlterTable
ALTER TABLE "biometric_consent_record" ADD COLUMN "storageHost" TEXT;
ALTER TABLE "biometric_consent_record" ADD COLUMN "storageOutcome" TEXT;
