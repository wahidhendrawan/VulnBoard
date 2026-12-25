import type { Prisma } from '@prisma/client';
import { assessCvss, CvssError, type CvssVersion } from './cvss';
import {
  isRemediationStatus,
  isRetestStatus,
  isTicketProvider,
  type RemediationStatus,
  type RetestStatus,
  type RiskFinding,
  type TicketProvider,
} from './risk';

export class RemediationValidationError extends Error {
  statusCode = 400;

  constructor(message: string) {
    super(message);
    this.name = 'RemediationValidationError';
  }
}

export interface RemediationFinding extends RiskFinding {
  remediationNote: string | null;
}

/** Map a persisted finding row (or API-shaped finding) to the fields the remediation rules read. */
export function toRemediationFinding(finding: RiskFinding & { remediationNote: string | null }): RemediationFinding {
  return {
    severity: finding.severity,
    status: finding.status,
    retestStatus: finding.retestStatus,
    owner: finding.owner ?? null,
    cve: finding.cve ?? null,
    dueDate: finding.dueDate ?? null,
    createdAt: finding.createdAt,
    updatedAt: finding.updatedAt ?? null,
    resolvedAt: finding.resolvedAt ?? null,
    retestedAt: finding.retestedAt ?? null,
    cvssVersion: finding.cvssVersion ?? null,
    cvssScore: finding.cvssScore ?? null,
    cvssVector: finding.cvssVector ?? null,
    epssScore: finding.epssScore ?? null,
    epssPercentile: finding.epssPercentile ?? null,
    epssUpdatedAt: finding.epssUpdatedAt ?? null,
    kevListed: finding.kevListed,
    kevDueDate: finding.kevDueDate ?? null,
    kevRansomware: finding.kevRansomware,
    ticketProvider: finding.ticketProvider ?? null,
    ticketKey: finding.ticketKey ?? null,
    ticketUrl: finding.ticketUrl ?? null,
    remediationNote: finding.remediationNote ?? null,
  };
}

export interface RemediationPatch {
  status?: RemediationStatus;
  retestStatus?: RetestStatus;
  owner?: string | null;
  dueDate?: Date | null;
  remediationNote?: string | null;
  ticketProvider?: TicketProvider | null;
  ticketKey?: string | null;
  ticketUrl?: string | null;
  cve?: string | null;
  cvssVersion?: CvssVersion | null;
  cvssScore?: number | null;
  cvssVector?: string | null;
  epssScore?: number | null;
  epssPercentile?: number | null;
  epssUpdatedAt?: Date | null;
  kevListed?: boolean;
  kevDueDate?: Date | null;
  kevRansomware?: boolean;
}

export interface FieldChange {
  from: unknown;
  to: unknown;
}

export interface RemediationUpdate {
  data: Prisma.FindingUpdateInput;
  changes: Record<string, FieldChange>;
  action: string | null;
  metadata: Record<string, unknown>;
  noop: boolean;
}

export interface RetestInput {
  result: 'passed' | 'failed';
  note?: string | null;
}

function serializeValue(value: unknown): unknown {
  if (value instanceof Date) return value.toISOString();
  return value;
}

function valuesEqual(left: unknown, right: unknown): boolean {
  if (left instanceof Date && right instanceof Date) return left.getTime() === right.getTime();
  return left === right;
}

/** Infer the ticket provider from a ticket URL; self-hosted/unknown hosts map to `other`. */
export function inferTicketProvider(ticketUrl: string): TicketProvider {
  try {
    const url = new URL(ticketUrl);
    const host = url.hostname.toLowerCase();
    if (host === 'github.com' || host === 'www.github.com') return 'github';
    if (host === 'atlassian.net' || host.endsWith('.atlassian.net')) return 'jira';
    if (host === 'linear.app' || host.endsWith('.linear.app')) return 'linear';
    return 'other';
  } catch {
    return 'other';
  }
}

/**
 * Turn a remediation patch into a validated Prisma update plus a change log.
 *
 * Workflow rules enforced here (and therefore by every caller):
 *  - `resolved` requires `retestStatus: "passed"`; `passed` requires `resolved`.
 *  - Reopening a resolved finding resets the retest status to `not_requested`
 *    unless the caller explicitly chooses a retest outcome.
 *  - `accepted` and `false_positive` require a remediation note.
 *  - CVSS vectors are validated and scored; a supplied score must match the
 *    calculated base score (0.1 tolerance for rounding).
 *  - KEV metadata cannot be set while `kevListed` is false.
 *  - A ticket URL without an explicit provider gets the provider inferred.
 */
export function prepareRemediationUpdate(
  existing: RemediationFinding,
  patch: RemediationPatch,
  now: Date,
): RemediationUpdate {
  const data: Record<string, unknown> = {};
  const changes: Record<string, FieldChange> = {};

  const set = (field: string, next: unknown, current: unknown): void => {
    if (valuesEqual(next, current)) return;
    changes[field] = { from: serializeValue(current), to: serializeValue(next) };
    data[field] = next;
  };

  /* ── Lifecycle: status + retest ─────────────────────────────────────── */
  const existingStatus: RemediationStatus = isRemediationStatus(existing.status) ? existing.status : 'open';
  const existingRetest: RetestStatus = isRetestStatus(existing.retestStatus) ? existing.retestStatus : 'not_requested';
  let nextStatus: RemediationStatus = patch.status ?? existingStatus;
  let nextRetest: RetestStatus = patch.retestStatus ?? existingRetest;
  const metadata: Record<string, unknown> = {};

  // A passed retest only makes sense on a resolved finding. Reopening one
  // without naming a new outcome clears the stale retest state.
  if (
    patch.status !== undefined
    && existingStatus === 'resolved'
    && patch.status !== 'resolved'
    && patch.retestStatus === undefined
  ) {
    nextRetest = 'not_requested';
    metadata.auto_reset_retest = true;
  }

  if (nextStatus === 'resolved' && nextRetest !== 'passed') {
    throw new RemediationValidationError(
      "A finding can only be resolved after a passed retest: set status='resolved' together with retestStatus='passed', or use POST /api/findings/:id/retest.",
    );
  }
  if (nextRetest === 'passed' && nextStatus !== 'resolved') {
    throw new RemediationValidationError("retestStatus 'passed' is only valid while status is 'resolved'.");
  }

  const nextNote = patch.remediationNote !== undefined ? patch.remediationNote : (existing.remediationNote ?? null);
  if ((nextStatus === 'accepted' || nextStatus === 'false_positive') && !(nextNote && nextNote.trim())) {
    throw new RemediationValidationError(`A remediation note is required when status is '${nextStatus}'.`);
  }

  set('status', nextStatus, existing.status);
  set('retestStatus', nextRetest, existing.retestStatus);

  const nextResolvedAt = nextStatus === 'resolved'
    ? (existingStatus === 'resolved' && existing.resolvedAt ? existing.resolvedAt : now)
    : null;
  const nextRetestedAt = nextRetest === 'passed' || nextRetest === 'failed'
    ? (existingRetest === nextRetest && existing.retestedAt ? existing.retestedAt : now)
    : null;
  set('resolvedAt', nextResolvedAt, existing.resolvedAt ?? null);
  set('retestedAt', nextRetestedAt, existing.retestedAt ?? null);

  /* ── Ownership, SLA and notes ───────────────────────────────────────── */
  if (patch.owner !== undefined) {
    set('owner', patch.owner, existing.owner ?? null);
  }
  if (patch.dueDate !== undefined) {
    set('dueDate', patch.dueDate, existing.dueDate ?? null);
  }
  if (patch.remediationNote !== undefined) {
    set('remediationNote', nextNote, existing.remediationNote ?? null);
  }

  /* ── External ticket link ───────────────────────────────────────────── */
  if (patch.ticketProvider !== undefined || patch.ticketKey !== undefined || patch.ticketUrl !== undefined) {
    let nextProvider: TicketProvider | null = patch.ticketProvider !== undefined
      ? patch.ticketProvider
      : (isTicketProvider(existing.ticketProvider) ? existing.ticketProvider : null);
    let nextKey = patch.ticketKey !== undefined ? patch.ticketKey : (existing.ticketKey ?? null);
    const nextUrl = patch.ticketUrl !== undefined ? patch.ticketUrl : (existing.ticketUrl ?? null);

    if (patch.ticketUrl !== undefined && patch.ticketUrl !== null && patch.ticketProvider === undefined) {
      nextProvider = inferTicketProvider(patch.ticketUrl);
    }
    if (patch.ticketUrl === null && patch.ticketProvider === undefined && patch.ticketKey === undefined) {
      nextProvider = null;
      nextKey = null;
    }

    set('ticketProvider', nextProvider, existing.ticketProvider ?? null);
    set('ticketKey', nextKey, existing.ticketKey ?? null);
    set('ticketUrl', nextUrl, existing.ticketUrl ?? null);
  }

  /* ── CVE + CVSS ─────────────────────────────────────────────────────── */
  if (patch.cve !== undefined) {
    set('cve', patch.cve === null ? null : patch.cve.toUpperCase(), existing.cve ?? null);
  }

  if (patch.cvssVersion !== undefined || patch.cvssScore !== undefined || patch.cvssVector !== undefined) {
    const currentVersion = (existing.cvssVersion ?? null) as CvssVersion | null;
    let nextVersion: CvssVersion | null;
    let nextVector: string | null;
    let nextScore: number | null;

    if (patch.cvssVersion === null && patch.cvssScore === undefined && patch.cvssVector === undefined) {
      // Clearing the version alone clears the whole CVSS assessment.
      nextVersion = null;
      nextVector = null;
      nextScore = null;
    } else {
      const version = patch.cvssVersion !== undefined ? patch.cvssVersion : currentVersion;
      const vector = patch.cvssVector !== undefined ? patch.cvssVector : (existing.cvssVector ?? null);
      const scoreInput = patch.cvssScore !== undefined ? patch.cvssScore : (existing.cvssScore ?? null);

      if (vector !== null) {
        if (!version) {
          throw new RemediationValidationError('cvssVersion is required when cvssVector is provided (use "4.0" or "3.1").');
        }
        let assessment;
        try {
          assessment = assessCvss(version, vector);
        } catch (error) {
          if (error instanceof CvssError) throw new RemediationValidationError(error.message);
          throw error;
        }
        if (scoreInput !== null && Math.abs(scoreInput - assessment.baseScore) > 0.05) {
          throw new RemediationValidationError(
            `cvssScore ${scoreInput} does not match the CVSS ${assessment.version} base score ${assessment.baseScore} calculated from the supplied vector.`,
          );
        }
        nextVersion = assessment.version;
        nextVector = assessment.vector;
        nextScore = assessment.baseScore;
      } else if (scoreInput !== null) {
        if (!version) {
          throw new RemediationValidationError('cvssVersion is required when cvssScore is provided (use "4.0" or "3.1").');
        }
        nextVersion = version;
        nextVector = null;
        nextScore = scoreInput;
      } else {
        if (patch.cvssVersion !== undefined && patch.cvssVersion !== null) {
          throw new RemediationValidationError('cvssVersion requires cvssScore or cvssVector.');
        }
        nextVersion = null;
        nextVector = null;
        nextScore = null;
      }
    }

    set('cvssVersion', nextVersion, existing.cvssVersion ?? null);
    set('cvssScore', nextScore, existing.cvssScore ?? null);
    set('cvssVector', nextVector, existing.cvssVector ?? null);
  }

  /* ── EPSS ───────────────────────────────────────────────────────────── */
  if (patch.epssScore !== undefined || patch.epssPercentile !== undefined || patch.epssUpdatedAt !== undefined) {
    const nextScore = patch.epssScore !== undefined ? patch.epssScore : (existing.epssScore ?? null);
    const nextPercentile = patch.epssPercentile !== undefined ? patch.epssPercentile : (existing.epssPercentile ?? null);
    const hasEpss = nextScore !== null || nextPercentile !== null;
    let nextUpdatedAt = patch.epssUpdatedAt !== undefined ? patch.epssUpdatedAt : (existing.epssUpdatedAt ?? null);
    if (hasEpss) {
      if (!nextUpdatedAt) nextUpdatedAt = now;
    } else if (patch.epssUpdatedAt === undefined) {
      nextUpdatedAt = null;
    }

    set('epssScore', nextScore, existing.epssScore ?? null);
    set('epssPercentile', nextPercentile, existing.epssPercentile ?? null);
    set('epssUpdatedAt', nextUpdatedAt, existing.epssUpdatedAt ?? null);
  }

  /* ── CISA KEV ───────────────────────────────────────────────────────── */
  if (patch.kevListed !== undefined || patch.kevDueDate !== undefined || patch.kevRansomware !== undefined) {
    let nextListed = patch.kevListed !== undefined ? patch.kevListed : existing.kevListed;
    let nextDue = patch.kevDueDate !== undefined ? patch.kevDueDate : (existing.kevDueDate ?? null);
    let nextRansomware = patch.kevRansomware !== undefined ? patch.kevRansomware : existing.kevRansomware;

    if (patch.kevListed === false) {
      // Un-listing a finding clears metadata the caller did not explicitly set.
      if (patch.kevDueDate === undefined) nextDue = null;
      if (patch.kevRansomware === undefined) nextRansomware = false;
    }
    if (!nextListed) {
      if (patch.kevDueDate !== undefined && patch.kevDueDate !== null) {
        throw new RemediationValidationError('kevDueDate requires kevListed=true.');
      }
      if (patch.kevRansomware === true) {
        throw new RemediationValidationError('kevRansomware requires kevListed=true.');
      }
    }

    set('kevListed', nextListed, existing.kevListed);
    set('kevDueDate', nextDue, existing.kevDueDate ?? null);
    set('kevRansomware', nextRansomware, existing.kevRansomware);
  }

  /* ── Activity action ────────────────────────────────────────────────── */
  let action: string | null = null;
  if ('status' in changes) {
    action = 'status.changed';
  } else if ('retestStatus' in changes) {
    if (nextRetest === 'passed') action = 'retest.passed';
    else if (nextRetest === 'failed') action = 'retest.failed';
    else if (nextRetest === 'requested') action = 'retest.requested';
    else action = 'retest.reset';
  } else if ('ticketUrl' in changes || 'ticketProvider' in changes || 'ticketKey' in changes) {
    const nextTicketUrl = patch.ticketUrl !== undefined ? patch.ticketUrl : (existing.ticketUrl ?? null);
    action = nextTicketUrl ? 'ticket.linked' : 'ticket.unlinked';
  } else if (
    ['cve', 'cvssVersion', 'cvssScore', 'cvssVector', 'epssScore', 'epssPercentile', 'epssUpdatedAt', 'kevListed', 'kevDueDate', 'kevRansomware']
      .some((field) => field in changes)
  ) {
    action = 'risk.updated';
  } else if (['owner', 'dueDate', 'remediationNote'].some((field) => field in changes)) {
    action = 'remediation.updated';
  }

  const noop = Object.keys(changes).length === 0;
  return {
    data: data as Prisma.FindingUpdateInput,
    changes,
    action: noop ? null : action,
    metadata: noop ? {} : { ...metadata, changes },
    noop,
  };
}

/**
 * Retest outcome endpoint helper. Passing a retest resolves the finding;
 * failing it moves the finding back to `in_progress` and clears `resolvedAt`.
 */
export function prepareRetestUpdate(
  existing: RemediationFinding,
  input: RetestInput,
  now: Date,
): RemediationUpdate {
  const patch: RemediationPatch = {
    status: input.result === 'passed' ? 'resolved' : 'in_progress',
    retestStatus: input.result === 'passed' ? 'passed' : 'failed',
  };
  if (input.note !== undefined) patch.remediationNote = input.note;

  const update = prepareRemediationUpdate(existing, patch, now);
  const data = update.data as Record<string, unknown>;
  const force = (field: 'retestedAt' | 'resolvedAt', next: Date | null, current: Date | null): void => {
    if (valuesEqual(next, current)) return;
    update.changes[field] = { from: serializeValue(current), to: serializeValue(next) };
    data[field] = next;
  };

  force('retestedAt', now, existing.retestedAt ?? null);
  if (input.result === 'passed') {
    force('resolvedAt', existing.status === 'resolved' && existing.resolvedAt ? existing.resolvedAt : now, existing.resolvedAt ?? null);
  } else {
    force('resolvedAt', null, existing.resolvedAt ?? null);
  }

  // A retest call always records an activity, even when the state was already
  // identical (the timestamp and activity feed still reflect the new check).
  update.noop = false;
  update.action = input.result === 'passed' ? 'retest.passed' : 'retest.failed';
  update.metadata = {
    ...update.metadata,
    changes: update.changes,
    retest: input.result,
  };
  return update;
}
