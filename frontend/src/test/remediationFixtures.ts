import type {
  FindingActivity,
  FindingRisk,
  FindingsSummary,
  RemediationFinding,
  TicketProviderStatus,
} from '../types';

export type RiskOverrides = Partial<Omit<FindingRisk, 'priority' | 'sla' | 'retest'>> & {
  priority?: Partial<FindingRisk['priority']> & { factors?: Partial<FindingRisk['priority']['factors']> };
  sla?: Partial<FindingRisk['sla']>;
  retest?: Partial<FindingRisk['retest']>;
};

export function makeRisk(overrides: RiskOverrides = {}): FindingRisk {
  const base: FindingRisk = {
    open: true,
    closed: false,
    priority: {
      score: 85,
      label: 'P0',
      factors: { severity: 70, cvss: 0, epss: 0, kev: 15 },
    },
    sla: {
      status: 'overdue',
      overdue: true,
      effectiveDueDate: '2026-12-22T00:00:00.000Z',
      dueDate: null,
      slaDueDate: '2026-12-22T00:00:00.000Z',
      kevDueDate: null,
      dueSource: 'sla',
      daysUntilDue: -2,
    },
    cvss: null,
    epss: null,
    kev: null,
    retest: { status: 'not_requested', retestedAt: null, resolvedAt: null },
  };
  return {
    ...base,
    ...overrides,
    priority: {
      ...base.priority,
      ...(overrides.priority ?? {}),
      factors: { ...base.priority.factors, ...(overrides.priority?.factors ?? {}) },
    },
    sla: { ...base.sla, ...(overrides.sla ?? {}) },
    retest: { ...base.retest, ...(overrides.retest ?? {}) },
  };
}

type FindingOverrides = Partial<Omit<RemediationFinding, 'risk'>> & { risk?: RiskOverrides };

export function makeFinding(overrides: FindingOverrides = {}): RemediationFinding {
  const base: RemediationFinding = {
    id: 'finding-1',
    engagementId: 'eng-1',
    title: 'SQL Injection',
    severity: 'High',
    description: 'The login endpoint concatenates user input into SQL.',
    impact: 'An attacker can read or modify any table.',
    evidence: 'sqlmap confirmed boolean-based blind injection.',
    recommendation: 'Use parameterized queries.',
    controlId: 'A03',
    cve: 'CVE-2026-12345',
    status: 'in_progress',
    retestStatus: 'not_requested',
    owner: 'appsec@acme.test',
    dueDate: null,
    remediationNote: null,
    ticketProvider: null,
    ticketKey: null,
    ticketUrl: null,
    cvssVersion: null,
    cvssScore: null,
    cvssVector: null,
    epssScore: null,
    epssPercentile: null,
    epssUpdatedAt: null,
    kevListed: false,
    kevDueDate: null,
    kevRansomware: false,
    resolvedAt: null,
    retestedAt: null,
    createdAt: '2026-12-20T00:00:00.000Z',
    updatedAt: '2026-12-22T00:00:00.000Z',
    engagement: { id: 'eng-1', clientName: 'Acme', projectName: 'Portal' },
    risk: makeRisk(),
    activities: [],
  };
  const { risk, ...rest } = overrides;
  return { ...base, ...rest, risk: makeRisk(risk ?? {}) };
}

export function makeSummary(overrides: Partial<FindingsSummary> = {}): FindingsSummary {
  return {
    total: 1,
    open: 1,
    overdue: 1,
    dueSoon: 0,
    kevListed: 0,
    byStatus: { open: 0, triaged: 0, in_progress: 1, resolved: 0, accepted: 0, false_positive: 0 },
    bySeverity: { Critical: 0, High: 1, Medium: 0, Low: 0 },
    byPriority: { P0: 1, P1: 0, P2: 0, P3: 0 },
    ...overrides,
  };
}

export function makeActivity(overrides: Partial<FindingActivity> = {}): FindingActivity {
  return {
    id: 'activity-1',
    findingId: 'finding-1',
    actorId: 'user-1',
    actorEmail: 'analyst@acme.test',
    action: 'finding.created',
    note: null,
    metadata: null,
    createdAt: '2026-12-20T00:00:00.000Z',
    ...overrides,
  };
}

export const GITHUB_CONFIGURED_PROVIDERS: TicketProviderStatus[] = [
  { provider: 'github', configured: true, missing: [] },
  { provider: 'jira', configured: false, missing: ['JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT_KEY'] },
  { provider: 'linear', configured: false, missing: ['LINEAR_API_KEY', 'LINEAR_TEAM_ID'] },
];

export const NO_PROVIDERS: TicketProviderStatus[] = [
  { provider: 'github', configured: false, missing: ['GITHUB_TICKET_TOKEN', 'GITHUB_TICKET_REPO'] },
  { provider: 'jira', configured: false, missing: ['JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT_KEY'] },
  { provider: 'linear', configured: false, missing: ['LINEAR_API_KEY', 'LINEAR_TEAM_ID'] },
];
