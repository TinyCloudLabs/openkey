-- New accounts start with passkeyApprovalMode NEVER (was SENSITIVE). Changes the column default only: existing rows
-- keep their stored mode, nothing is backfilled, and the CHECK constraint is unchanged. Metadata-only, no table rewrite.
ALTER TABLE "user" ALTER COLUMN "passkeyApprovalMode" SET DEFAULT 'NEVER';
