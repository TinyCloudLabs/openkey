-- CreateTable
CREATE TABLE "sweep_lease" (
    "name" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "acquiredAt" TIMESTAMPTZ(3) NOT NULL,
    "heartbeatAt" TIMESTAMPTZ(3) NOT NULL,
    "leaseUntil" TIMESTAMPTZ(3),

    CONSTRAINT "sweep_lease_pkey" PRIMARY KEY ("name")
);
