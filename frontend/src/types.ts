export type Framework = { id: string; name: string; version?: string; description: string; controlsCount: number; };
export type Template = { id: string; frameworkId: string; name: string; description: string; };
export type FindingInput = {
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  controlId?: string;
  description?: string;
  impact?: string;
  evidence?: string;
  recommendation?: string;
};
export type User = { id: string; email: string; name: string; company?: string; };
export type Engagement = {
  id: string; clientName: string; projectName: string;
  scope: string; testingType: string; methodology: string;
  frameworkId: string; templateId: string;
  language?: string; logoUrl?: string; brandColor?: string;
  createdAt: string;
};
export type FindingTemplate = {
  id: string; title: string; severity: string;
  controlId?: string; description: string;
  impact: string; recommendation: string;
  category?: string; language?: string;
};

/* ── Remediation tracking ──────────────────────────────────────────────── */

export type RemediationStatus = 'open' | 'triaged' | 'in_progress' | 'resolved' | 'accepted' | 'false_positive';
export type RetestStatus = 'not_requested' | 'requested' | 'passed' | 'failed';
export type TicketProvider = 'github' | 'jira' | 'linear' | 'other';
export type TicketCreationProvider = 'github' | 'jira' | 'linear';
export type PriorityLabel = 'P0' | 'P1' | 'P2' | 'P3';
export type SlaStatus = 'closed' | 'overdue' | 'due_soon' | 'on_track';

export type FindingRisk = {
  open: boolean;
  closed: boolean;
  priority: {
    score: number;
    label: PriorityLabel | 'closed';
    factors: { severity: number; cvss: number; epss: number; kev: number };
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
  cvss: { version: string | null; score: number; vector: string | null; severity: string } | null;
  epss: { score: number | null; percentile: number | null; updatedAt: string | null } | null;
  kev: { listed: boolean; ransomware: boolean; dueDate: string | null } | null;
  retest: { status: string; retestedAt: string | null; resolvedAt: string | null };
};

export type FindingActivity = {
  id: string;
  findingId: string;
  actorId: string | null;
  actorEmail: string | null;
  action: string;
  note: string | null;
  metadata: unknown;
  createdAt: string;
};

export type RemediationFinding = {
  id: string;
  engagementId: string;
  title: string;
  severity: string;
  description?: string | null;
  impact?: string | null;
  evidence?: string | null;
  recommendation?: string | null;
  controlId?: string | null;
  cve: string | null;
  status: RemediationStatus;
  retestStatus: RetestStatus;
  owner: string | null;
  dueDate: string | null;
  remediationNote: string | null;
  ticketProvider: TicketProvider | null;
  ticketKey: string | null;
  ticketUrl: string | null;
  cvssVersion: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  epssUpdatedAt: string | null;
  kevListed: boolean;
  kevDueDate: string | null;
  kevRansomware: boolean;
  resolvedAt: string | null;
  retestedAt: string | null;
  createdAt: string;
  updatedAt: string;
  engagement?: { id: string; clientName: string; projectName: string };
  risk: FindingRisk;
  activities?: FindingActivity[];
};

export type FindingsSummary = {
  total: number;
  open: number;
  overdue: number;
  dueSoon: number;
  kevListed: number;
  byStatus: Record<RemediationStatus, number>;
  bySeverity: Record<'Critical' | 'High' | 'Medium' | 'Low', number>;
  byPriority: Record<PriorityLabel, number>;
};

export type FindingsListResponse = {
  items: RemediationFinding[];
  total: number;
  limit: number;
  offset: number;
  summary: FindingsSummary;
};

export type TicketProviderStatus = {
  provider: TicketCreationProvider;
  configured: boolean;
  missing: string[];
};

export type TicketCreated = {
  provider: TicketCreationProvider;
  key: string;
  url: string;
  title: string;
  truncated: boolean;
};

export type FindingMutationResponse = RemediationFinding & { activity: FindingActivity | null };

export type CreateTicketResponse = FindingMutationResponse & { ticket: TicketCreated };
