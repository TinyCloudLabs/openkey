-- Own-node account setup (TC-4436; apps/api routes/account-setup.ts). Two changes to "account_setup_request", no
-- data change:
-- 1. 'custom' joins the placements a request may carry: the owner typed their own node on OpenKey's page.
--    The CHECK is replaced, not altered: Postgres cannot change a CHECK in place.
-- 2. A request outlives the session that made it: "sessionId" becomes nullable and its foreign key ON DELETE SET NULL
--    (was CASCADE). The owner's latest approved request is what keeps OpenKey from setting their account up on
--    TinyCloud hosting after they chose their own node (services/tinycloud-bootstrap.ts ownerChoseOwnNode); with the
--    cascade, signing out or a session expiring deleted it. The routes look a request up by { id, userId, sessionId },
--    so a request whose session ended can no longer be approved, finished or read. Postgres cannot change a foreign
--    key's ON DELETE in place either, so it is dropped and added again.
-- Locks: dropping the foreign key takes ACCESS EXCLUSIVE on "session" as well as on "account_setup_request" (it removes
-- the foreign key's triggers on "session"), so while this runs no session is read or written: every signed-in request
-- waits. Both locks are taken first, "session" before "account_setup_request", the order a sign-out takes them in
-- (the session row, then its requests), so the two cannot deadlock on that order. Every statement after the LOCK only
-- changes the catalog, so the locks are held for milliseconds.
-- lock_timeout: waiting behind a long reader would queue every later read and write of both tables behind this
-- migration, so it gives up after five seconds and the deploy fails instead; run it again (also after a deadlock).
-- The migration runner sends each statement on its own, so the script opens its own transaction: SET LOCAL applies only
-- inside one, and every change commits together or not at all, so a rerun starts from the old schema.
-- NOT VALID, as in 20261125_0002: neither ADD scans the table. Every existing row meets both: every placement is in
-- the wider list, and every "sessionId" names a live session (the old foreign key held).
BEGIN;
SET LOCAL lock_timeout = '5s';
LOCK TABLE "session", "account_setup_request" IN ACCESS EXCLUSIVE MODE;
ALTER TABLE "account_setup_request" DROP CONSTRAINT "account_setup_request_placement_check";
ALTER TABLE "account_setup_request" ADD CONSTRAINT "account_setup_request_placement_check"
  CHECK ("placement" IN ('tinycloud', 'custom')) NOT VALID;
ALTER TABLE "account_setup_request" DROP CONSTRAINT "account_setup_request_sessionId_fkey";
ALTER TABLE "account_setup_request" ALTER COLUMN "sessionId" DROP NOT NULL;
ALTER TABLE "account_setup_request" ADD CONSTRAINT "account_setup_request_sessionId_fkey"
  FOREIGN KEY ("sessionId") REFERENCES "session"("id") ON DELETE SET NULL ON UPDATE CASCADE NOT VALID;
COMMIT;
