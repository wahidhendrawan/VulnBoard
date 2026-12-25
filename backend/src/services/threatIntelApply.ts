/**
 * Apply a normalized EPSS/KEV snapshot to findings.
 *
 * Shared by `POST /api/findings/enrich` (which passes the findings queried for
 * the snapshot CVEs) and the scheduled refresh job (which passes every finding
 * with a CVE so it can also clear KEV flags for CVEs that left the catalog).
 * Every update is validated with the remediation rules before anything is
 * written, and each changed finding receives a `risk.enriched` activity row
 * whose metadata records the source and the changed fields.
 */
import { db } from '../db';
import {
  prepareRemediationUpdate,
  toRemediationFinding,
  type RemediationFinding,
  type RemediationPatch,
  type RemediationUpdate,
} from './remediation';
import type { ThreatIntelSnapshot } from './threatIntel';

export interface ThreatIntelFinding extends RemediationFinding {
  id: string;
  tenantId: string;
  cve: string | null;
}

export interface ThreatIntelTenantSummary {
  findingsMatched: number;
  findingsUpdated: number;
  epssUpdated: number;
  kevUpdated: number;
  kevCleared: number;
  unchanged: number;
}

export interface ThreatIntelApplySummary extends ThreatIntelTenantSummary {
  epssEntries: number;
  kevEntries: number;
  matchedCves: string[];
  unmatchedCves: string[];
  updatedIds: string[];
  byTenant: Record<string, ThreatIntelTenantSummary>;
}

export interface ApplyThreatIntelOptions {
  snapshot: ThreatIntelSnapshot;
  /**
   * Candidate findings. Findings whose CVE is absent from the snapshot are
   * skipped unless `clearStaleKev` is enabled and they are currently KEV-listed.
   */
  findings: ThreatIntelFinding[];
  actor?: { id?: string | null; email?: string | null };
  /** Activity metadata label, e.g. `threat-intel` or `threat-intel-refresh`. */
  source?: string;
  now?: Date;
  /** Plan the updates and return counts without writing anything. */
  dryRun?: boolean;
  /**
   * Clear KEV flags for findings whose CVE is missing from the snapshot. Callers
   * must only set this when the KEV feed itself contained entries, otherwise an
   * empty/truncated feed would wrongly clear every flag.
   */
  clearStaleKev?: boolean;
}

function emptyTenantSummary(): ThreatIntelTenantSummary {
  return { findingsMatched: 0, findingsUpdated: 0, epssUpdated: 0, kevUpdated: 0, kevCleared: 0, unchanged: 0 };
}

/** Plan and persist EPSS/KEV enrichment; returns counts used by callers and audits. */
export async function applyThreatIntelSnapshot(options: ApplyThreatIntelOptions): Promise<ThreatIntelApplySummary> {
  const now = options.now ?? new Date();
  const source = options.source ?? 'threat-intel';
  const snapshot = options.snapshot;
  const epssByCve = new Map(snapshot.epss.map((entry) => [entry.cve, entry]));
  const kevByCve = new Map(snapshot.kev.map((entry) => [entry.cve, entry]));
  const cves = [...new Set([...epssByCve.keys(), ...kevByCve.keys()])];
  const matchedCves = new Set<string>();
  const byTenant: Record<string, ThreatIntelTenantSummary> = {};
  const tenantSummary = (tenantId: string): ThreatIntelTenantSummary => {
    byTenant[tenantId] ??= emptyTenantSummary();
    return byTenant[tenantId];
  };

  interface PlannedUpdate {
    finding: ThreatIntelFinding;
    prepared: RemediationUpdate;
    cve: string;
    stale: boolean;
  }
  const planned: PlannedUpdate[] = [];

  // Validate and plan every update before writing so a bad finding cannot
  // leave the batch partially applied.
  for (const finding of options.findings) {
    const cve = finding.cve?.trim().toUpperCase() || null;
    if (!cve) continue;
    const epss = epssByCve.get(cve);
    const kev = kevByCve.get(cve);
    const matched = Boolean(epss || kev);
    // Stale checking is keyed on KEV membership alone: a CVE may still be in
    // the EPSS feed while it has left the KEV catalog.
    const stale = options.clearStaleKev === true && !kev && finding.kevListed;
    if (!matched && !stale) continue;

    const tenant = tenantSummary(finding.tenantId);
    if (matched) {
      matchedCves.add(cve);
      tenant.findingsMatched += 1;
    }

    const patch: RemediationPatch = {};
    if (epss) {
      patch.epssScore = epss.score;
      patch.epssPercentile = epss.percentile;
      patch.epssUpdatedAt = epss.updatedAt ? new Date(epss.updatedAt) : now;
    }
    if (kev) {
      patch.kevListed = true;
      patch.kevDueDate = kev.dueDate ? new Date(kev.dueDate) : null;
      patch.kevRansomware = kev.ransomware ?? false;
    }
    if (stale) {
      // The CVE left the CISA KEV catalog: clear the inherited metadata too.
      patch.kevListed = false;
      patch.kevDueDate = null;
      patch.kevRansomware = false;
    }

    const prepared = prepareRemediationUpdate(toRemediationFinding(finding), patch, now);
    if (prepared.noop) {
      if (matched) {
        tenant.unchanged += 1;
      }
      continue;
    }

    const changedFields = Object.keys(prepared.changes);
    tenant.findingsUpdated += 1;
    if (changedFields.some((field) => field.startsWith('epss'))) tenant.epssUpdated += 1;
    if (changedFields.some((field) => field.startsWith('kev'))) tenant.kevUpdated += 1;
    if (stale) tenant.kevCleared += 1;
    planned.push({ finding, prepared, cve, stale });
  }

  if (!options.dryRun) {
    await db.$transaction(async (tx) => {
      for (const { finding, prepared, cve, stale } of planned) {
        await tx.finding.update({ where: { id: finding.id }, data: prepared.data });
        await tx.findingActivity.create({
          data: {
            findingId: finding.id,
            tenantId: finding.tenantId,
            actorId: options.actor?.id ?? null,
            actorEmail: options.actor?.email ?? null,
            action: 'risk.enriched',
            note: null,
            metadata: JSON.stringify({
              ...prepared.metadata,
              source,
              cve,
              ...(stale ? { stale: true } : {}),
            }),
          },
        });
      }
    });
  }

  const totals = emptyTenantSummary();
  for (const tenant of Object.values(byTenant)) {
    totals.findingsMatched += tenant.findingsMatched;
    totals.findingsUpdated += tenant.findingsUpdated;
    totals.epssUpdated += tenant.epssUpdated;
    totals.kevUpdated += tenant.kevUpdated;
    totals.kevCleared += tenant.kevCleared;
    totals.unchanged += tenant.unchanged;
  }

  return {
    epssEntries: snapshot.epss.length,
    kevEntries: snapshot.kev.length,
    matchedCves: [...matchedCves].sort(),
    unmatchedCves: cves.filter((cve) => !matchedCves.has(cve)),
    ...totals,
    updatedIds: planned.map((item) => item.finding.id),
    byTenant,
  };
}
