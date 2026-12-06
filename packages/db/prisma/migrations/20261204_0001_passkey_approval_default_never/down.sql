-- Reverts 20261204_0001_passkey_approval_default_never: the column default goes back to SENSITIVE. Rows are untouched.
ALTER TABLE "user" ALTER COLUMN "passkeyApprovalMode" SET DEFAULT 'SENSITIVE';
