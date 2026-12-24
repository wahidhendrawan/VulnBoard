-- CreateTable
CREATE TABLE "FindingActivity" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "findingId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "actorId" TEXT,
    "actorEmail" TEXT,
    "action" TEXT NOT NULL,
    "note" TEXT,
    "metadata" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "FindingActivity_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "FindingActivity_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);

-- RedefineTables
PRAGMA defer_foreign_keys=ON;
PRAGMA foreign_keys=OFF;
CREATE TABLE "new_Finding" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "engagementId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL DEFAULT 'default',
    "title" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "controlId" TEXT,
    "description" TEXT,
    "impact" TEXT,
    "evidence" TEXT,
    "recommendation" TEXT,
    "cve" TEXT,
    "status" TEXT NOT NULL DEFAULT 'open',
    "retestStatus" TEXT NOT NULL DEFAULT 'not_requested',
    "owner" TEXT,
    "dueDate" DATETIME,
    "remediationNote" TEXT,
    "ticketProvider" TEXT,
    "ticketKey" TEXT,
    "ticketUrl" TEXT,
    "cvssVersion" TEXT,
    "cvssScore" REAL,
    "cvssVector" TEXT,
    "epssScore" REAL,
    "epssPercentile" REAL,
    "epssUpdatedAt" DATETIME,
    "kevListed" BOOLEAN NOT NULL DEFAULT false,
    "kevDueDate" DATETIME,
    "kevRansomware" BOOLEAN NOT NULL DEFAULT false,
    "resolvedAt" DATETIME,
    "retestedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "Finding_engagementId_fkey" FOREIGN KEY ("engagementId") REFERENCES "Engagement" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "Finding_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);
INSERT INTO "new_Finding" ("controlId", "createdAt", "description", "engagementId", "evidence", "id", "impact", "recommendation", "severity", "tenantId", "title") SELECT "controlId", "createdAt", "description", "engagementId", "evidence", "id", "impact", "recommendation", "severity", "tenantId", "title" FROM "Finding";
DROP TABLE "Finding";
ALTER TABLE "new_Finding" RENAME TO "Finding";
CREATE INDEX "Finding_tenantId_createdAt_idx" ON "Finding"("tenantId", "createdAt" DESC);
CREATE INDEX "Finding_tenantId_status_idx" ON "Finding"("tenantId", "status");
CREATE INDEX "Finding_tenantId_cve_idx" ON "Finding"("tenantId", "cve");
CREATE INDEX "Finding_engagementId_status_idx" ON "Finding"("engagementId", "status");
CREATE INDEX "Finding_engagementId_idx" ON "Finding"("engagementId");
PRAGMA foreign_keys=ON;
PRAGMA defer_foreign_keys=OFF;

-- CreateIndex
CREATE INDEX "FindingActivity_findingId_createdAt_idx" ON "FindingActivity"("findingId", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "FindingActivity_tenantId_createdAt_idx" ON "FindingActivity"("tenantId", "createdAt" DESC);

-- Backfill a baseline timeline entry so findings created before remediation
-- tracking existed still show up in the activity feed.
INSERT INTO "FindingActivity" ("id", "findingId", "tenantId", "action", "metadata", "createdAt")
SELECT 'mig-' || "id", "id", "tenantId", 'finding.imported', '{"source":"remediation-tracking-migration"}', "createdAt" FROM "Finding";
