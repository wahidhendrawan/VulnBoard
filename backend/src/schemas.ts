import { z } from 'zod';
import { CVSS_VERSIONS } from './services/cvss';
import { TICKET_CREATION_PROVIDERS } from './services/ticketProviders';
import {
  REMEDIATION_STATUSES,
  RETEST_STATUSES,
  TICKET_PROVIDERS,
  normalizeSeverity,
} from './services/risk';

export const RegisterSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  name: z.string().min(1),
  company: z.string().optional(),
});

export const LoginSchema = z.object({
  email: z.string().email(),
  password: z.string(),
});

export const FindingSchema = z.object({
  title: z.string().min(1),
  severity: z.enum(['Critical', 'High', 'Medium', 'Low']),
  controlId: z.string().optional(),
  description: z.string().optional(),
  impact: z.string().optional(),
  evidence: z.string().optional(),
  recommendation: z.string().optional(),
});

export const ReportRequestSchema = z.object({
  clientName: z.string().min(1),
  projectName: z.string().min(1),
  scope: z.string().min(1),
  testingType: z.string().min(1),
  methodology: z.string().min(1),
  frameworkId: z.string().min(1),
  templateId: z.string().min(1),
  language: z.string().optional().default('en'),
  findings: z.array(FindingSchema),
});

export const EngagementSchema = z.object({
  clientName: z.string().min(1),
  projectName: z.string().min(1),
  scope: z.string().min(1),
  testingType: z.string().min(1),
  methodology: z.string().min(1),
  frameworkId: z.string().min(1),
  templateId: z.string().min(1),
  language: z.string().optional().default('en'),
  // Restrict logoUrl to https:// only, no internal IPs (SSRF prevention)
  logoUrl: z.string().url().startsWith('https://').optional(),
  brandColor: z.string().regex(/^#[0-9a-fA-F]{6}$/).optional(),
});

/* ── Remediation tracking ──────────────────────────────────────────────── */

const ISO_DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATETIME_WITH_OFFSET = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})$/;

/** Parse a date-only value (UTC midnight) or an RFC 3339 date-time with an offset. */
function parseIsoDate(value: string): Date | null {
  const trimmed = value.trim();
  if (ISO_DATE_ONLY.test(trimmed)) {
    const date = new Date(`${trimmed}T00:00:00.000Z`);
    if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== trimmed) return null;
    return date;
  }
  if (ISO_DATETIME_WITH_OFFSET.test(trimmed)) {
    const date = new Date(trimmed);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  return null;
}

const IsoDateValue = z.string()
  .refine((value) => parseIsoDate(value) !== null, {
    message: 'Must be an ISO-8601 date (YYYY-MM-DD) or an RFC 3339 date-time with a UTC offset',
  })
  .transform((value) => parseIsoDate(value) as Date);

const CveId = z.string()
  .trim()
  .regex(/^CVE-\d{4}-\d{4,}$/i, 'Must look like CVE-2024-12345')
  .transform((value) => value.toUpperCase());

/**
 * PATCH /api/findings/:id body. Unknown fields are rejected so typos do not
 * silently do nothing. `null` clears nullable fields; omitting keeps them.
 */
export const FindingRemediationPatchSchema = z.object({
  status: z.enum(REMEDIATION_STATUSES).optional(),
  retestStatus: z.enum(RETEST_STATUSES).optional(),
  owner: z.string().trim().min(1).max(120).nullable().optional(),
  dueDate: IsoDateValue.nullable().optional(),
  remediationNote: z.string().trim().min(1).max(4000).nullable().optional(),
  ticketProvider: z.enum(TICKET_PROVIDERS).nullable().optional(),
  ticketKey: z.string().trim().min(1).max(128).nullable().optional(),
  ticketUrl: z.string().trim().url().max(2048)
    .refine((value) => /^https?:\/\//i.test(value), 'ticketUrl must use http or https')
    .nullable().optional(),
  cve: CveId.nullable().optional(),
  cvssVersion: z.enum(CVSS_VERSIONS).nullable().optional(),
  cvssScore: z.number().finite().min(0).max(10).nullable().optional(),
  cvssVector: z.string().trim().min(10).max(512).nullable().optional(),
  epssScore: z.number().finite().min(0).max(1).nullable().optional(),
  epssPercentile: z.number().finite().min(0).max(1).nullable().optional(),
  epssUpdatedAt: IsoDateValue.nullable().optional(),
  kevListed: z.boolean().optional(),
  kevDueDate: IsoDateValue.nullable().optional(),
  kevRansomware: z.boolean().optional(),
}).strict().refine((value) => Object.keys(value).length > 0, {
  message: 'At least one remediation field must be provided.',
});

export const FindingRetestSchema = z.object({
  result: z.enum(['passed', 'failed']),
  note: z.string().trim().min(1).max(4000).optional(),
}).strict();

/**
 * POST /api/findings/:id/ticket body. The provider is optional when exactly one
 * provider is configured in the environment; destination URLs and tokens are
 * never accepted from the request.
 */
export const FindingTicketCreateSchema = z.object({
  provider: z.enum(TICKET_CREATION_PROVIDERS).optional(),
}).strict();

/**
 * POST /api/automation/tickets/sync body. Every field is optional: the default
 * polls every configured provider and auto-closes/comments on tickets linked
 * to findings that are closed in VulnBoard.
 */
export const TicketSyncRequestSchema = z.object({
  provider: z.enum(TICKET_CREATION_PROVIDERS).optional(),
  autoClose: z.boolean().optional(),
  comment: z.boolean().optional(),
}).strict();

/** POST /api/automation/threat-intel/refresh takes no body; reject unknown fields. */
export const ThreatIntelRefreshRequestSchema = z.object({}).strict();

const ThreatIntelEpssEntrySchema = z.object({
  cve: CveId,
  score: z.number().finite().min(0).max(1),
  percentile: z.number().finite().min(0).max(1),
  updatedAt: IsoDateValue.optional(),
}).strict();

const ThreatIntelKevEntrySchema = z.object({
  cve: CveId,
  dueDate: IsoDateValue.nullable().optional(),
  ransomware: z.boolean().optional(),
}).strict();

/**
 * Normalized EPSS/KEV snapshot accepted by POST /api/findings/enrich.
 * The CLI in src/scripts/buildThreatIntel.ts converts FIRST EPSS CSV and CISA
 * KEV JSON into this shape.
 */
export const ThreatIntelSnapshotSchema = z.object({
  epss: z.array(ThreatIntelEpssEntrySchema).max(1000).optional().default([]),
  kev: z.array(ThreatIntelKevEntrySchema).max(1000).optional().default([]),
}).strict().refine((value) => value.epss.length + value.kev.length > 0, {
  message: 'Provide at least one EPSS or KEV entry.',
});

export const ListFindingsQuerySchema = z.object({
  engagementId: z.string().trim().min(1).max(256).optional(),
  status: z.enum(REMEDIATION_STATUSES).optional(),
  retestStatus: z.enum(RETEST_STATUSES).optional(),
  severity: z.string().trim()
    .refine((value) => normalizeSeverity(value) !== null, 'severity must be one of Critical, High, Medium, Low')
    .transform((value) => normalizeSeverity(value)!)
    .optional(),
  owner: z.string().trim().min(1).max(120).optional(),
  cve: CveId.optional(),
  kev: z.enum(['true', 'false']).optional(),
  overdue: z.enum(['true', 'false']).optional(),
  sort: z.enum(['priority', 'due', 'created']).optional().default('priority'),
  limit: z.coerce.number().int().min(1).max(500).optional().default(100),
  offset: z.coerce.number().int().min(0).optional().default(0),
  all_tenants: z.enum(['true', 'false']).optional(),
});
