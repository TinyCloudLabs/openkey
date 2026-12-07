-- Adds 'openkey-account' to the stored authorities a bootstrap row may carry: OpenKey set up a managed account's
-- default spaces on TinyCloud hosting by its own default (a new account, or an account with Auto-Sign on that never
-- chose its own node), apps/api provision-authority.ts, STORED_PROVISION_AUTHORITIES; a test keeps the two lists
-- equal. The constraint is replaced, not altered, exactly as in 20261125_0002 (lock_timeout, one transaction, NOT
-- VALID: the ADD does not scan the table, and every existing value is in the wider list).
BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE "tinycloud_bootstrap_state" DROP CONSTRAINT "tinycloud_bootstrap_state_authority_check";
ALTER TABLE "tinycloud_bootstrap_state" ADD CONSTRAINT "tinycloud_bootstrap_state_authority_check"
  CHECK ("authority" IS NULL OR "authority" IN (
    'first-party-origin',
    'first-party-client',
    'first-party-native-client',
    'approval-request',
    'device-approval',
    'delegate-link-local',
    'account-setup',
    'openkey-account'
  )) NOT VALID;
COMMIT;
