-- Manual rollback for 20261214_0001_space_registration_request (Prisma does not run down files).
-- Also delete the row for this migration from "_prisma_migrations" if rolling back a deployed DB.
DROP TABLE "space_registration_request";
