-- D10 (2026-12-03): BOOTSTRAP CLAIM TOKEN — the first platform admin may be
-- created only with proof of possession of a single-use, expiring claim
-- token issued to the owner out-of-band. Only the SHA-256 hash of the raw
-- token is stored (the raw token exists exactly once, in the owner's
-- hands). Consumption is a single atomic UPDATE in the bootstrap route
-- (consumedAt set where still null and not expired) — one concurrent
-- request wins, every other loses deterministically.

-- CreateTable
CREATE TABLE "BootstrapClaim" (
    "id" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "consumedBy" TEXT,

    CONSTRAINT "BootstrapClaim_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "BootstrapClaim_tokenHash_key" ON "BootstrapClaim"("tokenHash");
