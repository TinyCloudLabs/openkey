-- One row per deleted account: every address the account held (managed, archived and external keys), the kind of each
-- and the time of the deletion. A consumer reads the rows in id order and keeps its own cursor. No email, no user id, no
-- name, and no foreign key to "user": the user row is gone when the row exists. Rows older than 60 days are deleted by the API.
-- "addressKinds" runs in the same order as "addresses": 'generated' for a sealed key OpenKey made inside the TEE (nobody
-- else holds it, so it can never come back under another account), 'external' for a wallet the account linked, which
-- outlives the account. An empty array means the kinds were not recorded; the feed then reports every address as
-- 'external', so a consumer that erases only 'generated' addresses erases nothing for such a row.
-- A new table: no existing row is read or locked.
CREATE TABLE "account_deletion_event" (
    "id" BIGSERIAL NOT NULL,
    "addresses" TEXT[] NOT NULL,
    "addressKinds" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "deletedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "account_deletion_event_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "account_deletion_event_addresses_check" CHECK (cardinality("addresses") > 0),
    CONSTRAINT "account_deletion_event_address_kinds_check" CHECK (
        cardinality("addressKinds") IN (0, cardinality("addresses"))
        AND "addressKinds" <@ ARRAY['generated', 'external']::TEXT[]
    )
);

CREATE INDEX "account_deletion_event_deletedAt_idx" ON "account_deletion_event"("deletedAt");
