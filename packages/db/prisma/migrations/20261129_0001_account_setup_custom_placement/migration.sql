-- Adds 'custom' to the placements an account setup request may carry: the owner typed their own node on OpenKey's
-- account setup page (TC-4436; apps/api routes/account-setup.ts). Widening only: no column, no data change.
-- The constraint is replaced, not altered: Postgres cannot change a CHECK in place.
-- lock_timeout: the DROP and the ADD each take ACCESS EXCLUSIVE on "account_setup_request". Waiting behind a long
-- reader would queue every later read and write of the table behind this migration, so it gives up after five
-- seconds and the deploy fails instead; run it again. The migration runner sends each statement on its own, so the
-- script opens its own transaction: SET LOCAL applies only inside one, and the DROP and the ADD commit together.
-- NOT VALID, as in 20261125_0002: the ADD does not scan the table. Every existing value is in the wider list.
BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE "account_setup_request" DROP CONSTRAINT "account_setup_request_placement_check";
ALTER TABLE "account_setup_request" ADD CONSTRAINT "account_setup_request_placement_check"
  CHECK ("placement" IN ('tinycloud', 'custom')) NOT VALID;
COMMIT;
