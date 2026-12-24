/**
 * Export stored VulnBoard findings as a shared `security-findings` v0.1
 * bundle (see https://github.com/wahidhendrawan/security-findings).
 *
 * Mapping decisions:
 *  - One shared finding per VulnBoard finding; one evidence record per finding.
 *    VulnBoard stores evidence as free-form text, so an evidence record carries
 *    that text as `content` with a SHA-256 hash. When the finding has no
 *    evidence text, a `reference` evidence record points back to VulnBoard so
 *    the required evidence link is still valid.
 *  - The engagement scope is the asset. A scope that is exactly an http(s) URL
 *    is exported as `web_application`; any other free-form scope is `other`.
 *  - VulnBoard severity (Critical/High/Medium/Low) maps to the shared
 *    lower-case scale; the four VulnBoard statuses map directly. Values that
 *    cannot be mapped stop the export instead of being guessed.
 *  - Everything VulnBoard knows beyond the shared shape (impact, remediation
 *    state, retest, owner, CVSS/EPSS/KEV, ticket link, engagement metadata) is
 *    preserved in the finding's `attributes` bag.
 */
import crypto from 'crypto';
import { severityFromCvssScore, type CvssSeverity } from './cvss';
import { VULNBOARD_URL, VULNBOARD_VERSION } from '../version';

export const SECURITY_FINDINGS_SCHEMA_VERSION = '0.1';

export type SharedSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type SharedStatus = 'open' | 'triaged' | 'in_progress' | 'resolved' | 'accepted' | 'false_positive';
export type SharedEvidenceKind = 'other' | 'reference';

export interface SharedAsset {
  type: string;
  id: string;
  name?: string;
  location?: string;
}

export interface SharedSource {
  tool: string;
  version?: string;
  url?: string;
}

export interface SharedFinding {
  schema_version: '0.1';
  id: string;
  source: SharedSource;
  title: string;
  description?: string;
  severity: SharedSeverity;
  status: SharedStatus;
  category: 'vulnerability';
  created_at: string;
  updated_at?: string;
  asset: SharedAsset;
  identifiers?: {
    cve?: string[];
    control_id?: string;
  };
  evidence: string[];
  remediation?: string;
  references?: string[];
  attributes?: Record<string, unknown>;
}

export interface SharedEvidence {
  schema_version: '0.1';
  id: string;
  finding_id: string;
  kind: SharedEvidenceKind;
  source_tool: string;
  collected_at: string;
  summary: string;
  content?: string;
  asset: SharedAsset;
  reference?: string;
  hash?: string;
  size_bytes?: number;
  metadata?: Record<string, unknown>;
}

export interface SharedBundle {
  schema_version: '0.1';
  generated_at: string;
  source: SharedSource;
  findings: SharedFinding[];
  evidence: SharedEvidence[];
  summary: {
    total: number;
    by_status: Record<SharedStatus, number>;
    by_severity: Record<SharedSeverity, number>;
  };
  attributes?: Record<string, unknown>;
}

export class SecurityFindingsExportError extends Error {
  statusCode = 422;

  constructor(message: string) {
    super(message);
    this.name = 'SecurityFindingsExportError';
  }
}

export interface ExportEngagement {
  id: string;
  clientName: string;
  projectName: string;
  scope: string;
  testingType: string;
  methodology: string;
  frameworkId: string;
  templateId: string;
  language?: string;
  createdAt: Date;
}

export interface ExportFinding {
  id: string;
  engagementId: string;
  title: string;
  severity: string;
  controlId: string | null;
  description: string | null;
  impact: string | null;
  evidence: string | null;
  recommendation: string | null;
  cve: string | null;
  status: string;
  retestStatus: string;
  owner: string | null;
  dueDate: Date | null;
  remediationNote: string | null;
  ticketProvider: string | null;
  ticketKey: string | null;
  ticketUrl: string | null;
  cvssVersion: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  epssUpdatedAt: Date | null;
  kevListed: boolean;
  kevDueDate: Date | null;
  kevRansomware: boolean;
  resolvedAt: Date | null;
  retestedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface BuildBundleOptions {
  engagement: ExportEngagement;
  findings: ExportFinding[];
  generatedAt?: Date;
  version?: string;
}

const SHARED_STATUSES: readonly SharedStatus[] = [
  'open',
  'triaged',
  'in_progress',
  'resolved',
  'accepted',
  'false_positive',
];
const SHARED_SEVERITIES: readonly SharedSeverity[] = ['info', 'low', 'medium', 'high', 'critical'];
const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

function toRfc3339(date: Date): string {
  if (!(date instanceof Date) || Number.isNaN(date.getTime())) {
    throw new SecurityFindingsExportError('Invalid date encountered while building the export');
  }
  return date.toISOString();
}

function isoOrNull(date: Date | null | undefined): string | null {
  return date ? toRfc3339(date) : null;
}

/** Cut a value to a schema limit without producing an empty string. */
function truncate(value: string, maxLength: number): string {
  if (value.length <= maxLength) return value;
  return `${value.slice(0, Math.max(0, maxLength - 3)).trimEnd()}...`;
}

function mapSeverity(raw: string, findingId: string): SharedSeverity {
  const normalized = String(raw ?? '').trim().toLowerCase();
  if (normalized === 'critical') return 'critical';
  if (normalized === 'high') return 'high';
  if (normalized === 'medium') return 'medium';
  if (normalized === 'low') return 'low';
  if (normalized === 'info' || normalized === 'informational') return 'info';
  throw new SecurityFindingsExportError(`Finding ${findingId} has an unsupported severity: ${JSON.stringify(raw)}`);
}

function mapStatus(raw: string, findingId: string): SharedStatus {
  const normalized = String(raw ?? '').trim().toLowerCase();
  if ((SHARED_STATUSES as readonly string[]).includes(normalized)) return normalized as SharedStatus;
  throw new SecurityFindingsExportError(`Finding ${findingId} has an unsupported status: ${JSON.stringify(raw)}`);
}

function idComponent(value: string): string {
  const cleaned = String(value ?? '').replace(/[^A-Za-z0-9._:-]/g, '-');
  return cleaned.length > 0 ? cleaned : 'unknown';
}

function sharedFindingId(engagementId: string, findingId: string): string {
  return truncate(`vulnboard:${idComponent(engagementId)}:${idComponent(findingId)}`, 256);
}

function sharedEvidenceId(engagementId: string, findingId: string): string {
  return `ev:${crypto.createHash('sha256').update(`${engagementId}\u0000${findingId}`).digest('hex').slice(0, 16)}`;
}

function buildAsset(engagement: ExportEngagement): SharedAsset {
  const scope = String(engagement.scope ?? '').trim();
  const isUrl = /^https?:\/\/\S+$/i.test(scope);
  const asset: SharedAsset = {
    type: isUrl ? 'web_application' : 'other',
    id: truncate(scope || engagement.id, 1024),
  };
  const name = String(engagement.projectName ?? '').trim();
  if (name) asset.name = truncate(name, 512);
  return asset;
}

function summarize(findings: SharedFinding[]): SharedBundle['summary'] {
  const by_status = Object.fromEntries(SHARED_STATUSES.map((status) => [status, 0])) as Record<SharedStatus, number>;
  const by_severity = Object.fromEntries(SHARED_SEVERITIES.map((severity) => [severity, 0])) as Record<SharedSeverity, number>;
  for (const finding of findings) {
    by_status[finding.status] += 1;
    by_severity[finding.severity] += 1;
  }
  return { total: findings.length, by_status, by_severity };
}

function buildEvidence(
  engagement: ExportEngagement,
  finding: ExportFinding,
  findingId: string,
  asset: SharedAsset,
): SharedEvidence {
  const rawEvidence = finding.evidence ?? '';
  const hasContent = rawEvidence.trim().length > 0;
  const title = truncate(finding.title.trim(), 200);
  const id = sharedEvidenceId(engagement.id, finding.id);
  const summary = truncate(
    hasContent
      ? `Evidence recorded in VulnBoard for: ${title}`
      : `No raw evidence attached in VulnBoard for: ${title}`,
    2048,
  );
  const evidence: SharedEvidence = {
    schema_version: SECURITY_FINDINGS_SCHEMA_VERSION,
    id,
    finding_id: findingId,
    kind: hasContent ? 'other' : 'reference',
    source_tool: 'VulnBoard',
    collected_at: toRfc3339(finding.createdAt),
    summary,
    asset: { ...asset },
    reference: truncate(`vulnboard://engagements/${idComponent(engagement.id)}/findings/${idComponent(finding.id)}`, 2048),
    metadata: {
      vulnboard_finding_id: finding.id,
      engagement_id: engagement.id,
      evidence_present: hasContent,
      original_field: hasContent ? 'Finding.evidence' : null,
    },
  };
  if (hasContent) {
    evidence.content = rawEvidence;
    evidence.hash = `sha256:${crypto.createHash('sha256').update(rawEvidence, 'utf8').digest('hex')}`;
    evidence.size_bytes = Buffer.byteLength(rawEvidence, 'utf8');
  }
  return evidence;
}

function buildFindingAttributes(
  engagement: ExportEngagement,
  finding: ExportFinding,
): Record<string, unknown> {
  let cvssSeverity: CvssSeverity | null = null;
  if (typeof finding.cvssScore === 'number' && Number.isFinite(finding.cvssScore)) {
    try {
      cvssSeverity = severityFromCvssScore(finding.cvssScore);
    } catch {
      cvssSeverity = null;
    }
  }
  const cvss = finding.cvssScore !== null || finding.cvssVersion !== null || finding.cvssVector !== null
    ? {
        version: finding.cvssVersion,
        score: finding.cvssScore,
        vector: finding.cvssVector,
        severity: cvssSeverity,
      }
    : null;
  const epss = finding.epssScore !== null || finding.epssPercentile !== null
    ? {
        score: finding.epssScore,
        percentile: finding.epssPercentile,
        updated_at: isoOrNull(finding.epssUpdatedAt),
      }
    : null;
  const kev = finding.kevListed || finding.kevDueDate !== null || finding.kevRansomware
    ? {
        listed: finding.kevListed,
        ransomware: finding.kevRansomware,
        due_date: isoOrNull(finding.kevDueDate),
      }
    : null;
  const ticket = finding.ticketUrl || finding.ticketProvider || finding.ticketKey
    ? {
        provider: finding.ticketProvider,
        key: finding.ticketKey,
        url: finding.ticketUrl,
      }
    : null;

  return {
    vulnboard_finding_id: finding.id,
    engagement_id: engagement.id,
    severity_raw: finding.severity,
    status: finding.status,
    retest_status: finding.retestStatus,
    owner: finding.owner,
    due_date: isoOrNull(finding.dueDate),
    remediation_note: finding.remediationNote,
    resolved_at: isoOrNull(finding.resolvedAt),
    retested_at: isoOrNull(finding.retestedAt),
    impact: finding.impact,
    control_id: finding.controlId,
    cve: finding.cve,
    ticket,
    cvss,
    epss,
    kev,
    engagement: {
      client_name: engagement.clientName,
      project_name: engagement.projectName,
      scope: engagement.scope,
      testing_type: engagement.testingType,
      methodology: engagement.methodology,
      framework_id: engagement.frameworkId,
      template_id: engagement.templateId,
      language: engagement.language ?? null,
      created_at: toRfc3339(engagement.createdAt),
    },
  };
}

/**
 * Build a validated-by-construction security-findings v0.1 bundle.
 * Throws SecurityFindingsExportError when stored data cannot be represented.
 */
export function buildSecurityFindingsBundle(options: BuildBundleOptions): SharedBundle {
  const { engagement, findings } = options;
  const generatedAt = options.generatedAt ?? new Date();
  const version = options.version ?? VULNBOARD_VERSION;
  const source: SharedSource = {
    tool: 'VulnBoard',
    ...(version ? { version: truncate(version, 64) } : {}),
    url: VULNBOARD_URL,
  };
  const asset = buildAsset(engagement);
  const seen = new Set<string>();
  const sharedFindings: SharedFinding[] = [];
  const sharedEvidence: SharedEvidence[] = [];

  for (const finding of findings) {
    const findingId = sharedFindingId(engagement.id, finding.id);
    if (!ID_PATTERN.test(findingId)) {
      throw new SecurityFindingsExportError(`Finding ${finding.id} cannot be represented as a shared finding id`);
    }
    if (seen.has(findingId)) {
      throw new SecurityFindingsExportError(`Duplicate finding id in export input: ${finding.id}`);
    }
    seen.add(findingId);

    const title = String(finding.title ?? '').trim();
    if (!title) throw new SecurityFindingsExportError(`Finding ${finding.id} has an empty title`);

    const severity = mapSeverity(finding.severity, finding.id);
    const status = mapStatus(finding.status, finding.id);
    const evidence = buildEvidence(engagement, finding, findingId, asset);
    sharedEvidence.push(evidence);

    const cve = finding.cve && CVE_PATTERN.test(finding.cve) ? finding.cve : null;
    const identifiers: SharedFinding['identifiers'] = {};
    if (cve) identifiers.cve = [cve];
    if (finding.controlId && finding.controlId.length <= 128) identifiers.control_id = finding.controlId;

    const description = finding.description?.trim();
    const remediation = finding.recommendation?.trim();
    const sharedFinding: SharedFinding = {
      schema_version: SECURITY_FINDINGS_SCHEMA_VERSION,
      id: findingId,
      source: { ...source },
      title: truncate(title, 512),
      severity,
      status,
      category: 'vulnerability',
      created_at: toRfc3339(finding.createdAt),
      asset: { ...asset },
      evidence: [evidence.id],
      attributes: buildFindingAttributes(engagement, finding),
    };
    if (finding.updatedAt) sharedFinding.updated_at = toRfc3339(finding.updatedAt);
    if (Object.keys(identifiers).length > 0) sharedFinding.identifiers = identifiers;
    if (description) sharedFinding.description = truncate(description, 8192);
    if (remediation) sharedFinding.remediation = truncate(remediation, 8192);
    if (cve) sharedFinding.references = [`https://nvd.nist.gov/vuln/detail/${cve}`];
    sharedFindings.push(sharedFinding);
  }

  return {
    schema_version: SECURITY_FINDINGS_SCHEMA_VERSION,
    generated_at: toRfc3339(generatedAt),
    source,
    findings: sharedFindings,
    evidence: sharedEvidence,
    summary: summarize(sharedFindings),
    attributes: {
      format: 'security-findings',
      schema_version: SECURITY_FINDINGS_SCHEMA_VERSION,
      engagement: {
        id: engagement.id,
        client_name: engagement.clientName,
        project_name: engagement.projectName,
        scope: engagement.scope,
        testing_type: engagement.testingType,
        methodology: engagement.methodology,
        framework_id: engagement.frameworkId,
        template_id: engagement.templateId,
        language: engagement.language ?? null,
        created_at: toRfc3339(engagement.createdAt),
      },
    },
  };
}
