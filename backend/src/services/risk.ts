import { severityFromCvssScore, type CvssSeverity } from './cvss';

export const REMEDIATION_STATUSES = [
  'open',
  'triaged',
  'in_progress',
  'resolved',
  'accepted',
  'false_positive',
] as const;
export type RemediationStatus = (typeof REMEDIATION_STATUSES)[number];

export const RETEST_STATUSES = ['not_requested', 'requested', 'passed', 'failed'] as const;
export type RetestStatus = (typeof RETEST_STATUSES)[number];

export const TICKET_PROVIDERS = ['github', 'jira', 'linear', 'other'] as const;
export type TicketProvider = (typeof TICKET_PROVIDERS)[number];

export const PRIORITY_LABELS = ['P0', 'P1', 'P2', 'P3'] as const;
export type PriorityLabel = (typeof PRIORITY_LABELS)[number];

export const CLOSED_STATUSES: readonly RemediationStatus[] = ['resolved', 'accepted', 'false_positive'];
export const OPEN_STATUSES: readonly RemediationStatus[] = ['open', 'triaged', 'in_progress'];

export const SEVERITY_VALUES = ['Critical', 'High', 'Medium', 'Low'] as const;
export type SeverityValue = (typeof SEVERITY_VALUES)[number];

const DAY_MS = 24 * 60 * 60 * 1000;
const DUE_SOON_DAYS = 3;

/** Remediation service-level target, in days from finding creation. */
export const SLA_DAYS: Record<SeverityValue, number> = {
  Critical: 7,
  High: 14,
  Medium: 30,
  Low: 90,
};

const SEVERITY_BASE_SCORE: Record<SeverityValue, number> = {
  Critical: 90,
  High: 70,
  Medium: 45,
  Low: 20,
};

/** Accepts the capitalized values used by VulnBoard and the lowercase shorthand used in filters. */
export function normalizeSeverity(value: string | null | undefined): SeverityValue | null {
  const normalized = String(value ?? '').trim().toLowerCase();
  if (normalized === 'critical') return 'Critical';
  if (normalized === 'high') return 'High';
  if (normalized === 'medium') return 'Medium';
  if (normalized === 'low') return 'Low';
  return null;
}

export function normalizeSeverityOrMedium(value: string | null | undefined): SeverityValue {
  return normalizeSeverity(value) ?? 'Medium';
}

export function isRemediationStatus(value: unknown): value is RemediationStatus {
  return typeof value === 'string' && (REMEDIATION_STATUSES as readonly string[]).includes(value);
}

export function isRetestStatus(value: unknown): value is RetestStatus {
  return typeof value === 'string' && (RETEST_STATUSES as readonly string[]).includes(value);
}

export function isTicketProvider(value: unknown): value is TicketProvider {
  return typeof value === 'string' && (TICKET_PROVIDERS as readonly string[]).includes(value);
}

export function isFindingClosed(status: string): boolean {
  return (CLOSED_STATUSES as readonly string[]).includes(status);
}

export interface RiskFinding {
  severity: string;
  status: string;
  retestStatus: string;
  owner: string | null;
  cve: string | null;
  dueDate: Date | null;
  createdAt: Date;
  updatedAt?: Date | null;
  resolvedAt: Date | null;
  retestedAt: Date | null;
  cvssVersion: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  epssUpdatedAt: Date | null;
  kevListed: boolean;
  kevDueDate: Date | null;
  kevRansomware: boolean;
  ticketProvider?: string | null;
  ticketKey?: string | null;
  ticketUrl?: string | null;
}

export type PriorityLabelOrClosed = PriorityLabel | 'closed';
export type SlaStatus = 'closed' | 'overdue' | 'due_soon' | 'on_track';

export interface FindingRisk {
  open: boolean;
  closed: boolean;
  priority: {
    score: number;
    label: PriorityLabelOrClosed;
    factors: {
      severity: number;
      cvss: number;
      epss: number;
      kev: number;
    };
  };
  sla: {
    status: SlaStatus;
    overdue: boolean;
    effectiveDueDate: string;
    dueDate: string | null;
    slaDueDate: string;
    kevDueDate: string | null;
    dueSource: 'explicit' | 'kev' | 'sla';
    daysUntilDue: number;
  };
  cvss: {
    version: string | null;
    score: number;
    vector: string | null;
    severity: CvssSeverity;
  } | null;
  epss: {
    score: number | null;
    percentile: number | null;
    updatedAt: string | null;
  } | null;
  kev: {
    listed: boolean;
    ransomware: boolean;
    dueDate: string | null;
  } | null;
  retest: {
    status: string;
    retestedAt: string | null;
    resolvedAt: string | null;
  };
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

export function priorityLabelFor(score: number): PriorityLabel {
  if (score >= 85) return 'P0';
  if (score >= 65) return 'P1';
  if (score >= 40) return 'P2';
  return 'P3';
}

/**
 * Deterministic remediation priority. The score is explainable from four
 * factors and never depends on the current time:
 *
 *   severity base (Critical 90 / High 70 / Medium 45 / Low 20)
 *   + CVSS uplift (CVSS score x 10, when it exceeds the severity base)
 *   + EPSS probability (0..1 x 15, capped at 15)
 *   + CISA KEV bonus (20, or 25 with known ransomware use)
 *
 * Closed findings keep their factors for display but are scored 0 and get the
 * `closed` label, so they never enter the active remediation queue.
 */
export function computeFindingRisk(finding: RiskFinding, now: Date = new Date()): FindingRisk {
  const severity = normalizeSeverityOrMedium(finding.severity);
  const closed = isFindingClosed(finding.status);
  const nowMs = now.getTime();

  const severityBase = SEVERITY_BASE_SCORE[severity];
  const cvssScore = typeof finding.cvssScore === 'number' && Number.isFinite(finding.cvssScore)
    ? clamp(finding.cvssScore, 0, 10)
    : null;
  const cvssRaw = cvssScore === null ? 0 : round1(cvssScore * 10);
  const cvssBoost = Math.max(0, round1(cvssRaw - severityBase));
  const epssBoost = typeof finding.epssScore === 'number' && Number.isFinite(finding.epssScore)
    ? round1(clamp(finding.epssScore, 0, 1) * 15)
    : 0;
  const kevBoost = finding.kevListed ? (finding.kevRansomware ? 25 : 20) : 0;
  const rawScore = severityBase + cvssBoost + epssBoost + kevBoost;
  const score = closed ? 0 : Math.min(100, Math.round(rawScore));

  const slaDue = new Date(finding.createdAt.getTime() + SLA_DAYS[severity] * DAY_MS);
  const explicitDue = finding.dueDate ?? null;
  let effectiveDue = explicitDue ?? slaDue;
  let dueSource: 'explicit' | 'kev' | 'sla' = explicitDue ? 'explicit' : 'sla';
  const kevDue = finding.kevDueDate ?? null;
  if (kevDue && kevDue.getTime() < effectiveDue.getTime()) {
    effectiveDue = kevDue;
    dueSource = 'kev';
  }

  const effectiveMs = effectiveDue.getTime();
  const overdue = !closed && nowMs > effectiveMs;
  let slaStatus: SlaStatus;
  if (closed) slaStatus = 'closed';
  else if (overdue) slaStatus = 'overdue';
  else if (effectiveMs - nowMs <= DUE_SOON_DAYS * DAY_MS) slaStatus = 'due_soon';
  else slaStatus = 'on_track';

  const cvss = cvssScore === null
    ? null
    : {
        version: finding.cvssVersion ?? null,
        score: cvssScore,
        vector: finding.cvssVector ?? null,
        severity: severityFromCvssScore(cvssScore),
      };
  const hasEpss = finding.epssScore !== null || finding.epssPercentile !== null;
  const hasKev = finding.kevListed || finding.kevDueDate !== null || finding.kevRansomware;

  return {
    open: !closed,
    closed,
    priority: {
      score,
      label: closed ? 'closed' : priorityLabelFor(score),
      factors: {
        severity: severityBase,
        cvss: cvssBoost,
        epss: epssBoost,
        kev: kevBoost,
      },
    },
    sla: {
      status: slaStatus,
      overdue,
      effectiveDueDate: effectiveDue.toISOString(),
      dueDate: explicitDue ? explicitDue.toISOString() : null,
      slaDueDate: slaDue.toISOString(),
      kevDueDate: kevDue ? kevDue.toISOString() : null,
      dueSource,
      daysUntilDue: Math.ceil((effectiveMs - nowMs) / DAY_MS),
    },
    cvss,
    epss: hasEpss
      ? {
          score: finding.epssScore,
          percentile: finding.epssPercentile,
          updatedAt: finding.epssUpdatedAt ? finding.epssUpdatedAt.toISOString() : null,
        }
      : null,
    kev: hasKev
      ? {
          listed: finding.kevListed,
          ransomware: finding.kevRansomware,
          dueDate: kevDue ? kevDue.toISOString() : null,
        }
      : null,
    retest: {
      status: finding.retestStatus,
      retestedAt: finding.retestedAt ? finding.retestedAt.toISOString() : null,
      resolvedAt: finding.resolvedAt ? finding.resolvedAt.toISOString() : null,
    },
  };
}

export type FindingWithRisk<T extends RiskFinding> = T & { risk: FindingRisk };

/** Attach the derived remediation view to a persisted finding. */
export function withRisk<T extends RiskFinding>(finding: T, now: Date = new Date()): FindingWithRisk<T> {
  return { ...finding, risk: computeFindingRisk(finding, now) };
}
