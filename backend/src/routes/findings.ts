import { Router } from 'express';
import type { Prisma } from '@prisma/client';
import { requireAuth, requireRole, AuthRequest, tenantWhere } from '../middleware/auth';
import { db } from '../db';
import { auditLog } from '../services/audit';
import {
  FindingRemediationPatchSchema,
  FindingRetestSchema,
  FindingTicketCreateSchema,
  ListFindingsQuerySchema,
  ThreatIntelSnapshotSchema,
} from '../schemas';
import {
  createTicket,
  resolveTicketProvider,
  ticketProviderStatus,
  TicketError,
  TicketProviderConfigError,
  TicketProviderRequestError,
} from '../services/ticketProviders';
import {
  prepareRemediationUpdate,
  prepareRetestUpdate,
  RemediationValidationError,
  toRemediationFinding,
  type RemediationUpdate,
} from '../services/remediation';
import { applyThreatIntelSnapshot, type ThreatIntelFinding } from '../services/threatIntelApply';
import {
  isRemediationStatus,
  normalizeSeverity,
  REMEDIATION_STATUSES,
  withRisk,
  type FindingRisk,
  type PriorityLabel,
  type RemediationStatus,
  type RiskFinding,
} from '../services/risk';

const router = Router();
router.use(requireAuth);

interface ActivityRecord {
  id: string;
  findingId: string;
  tenantId: string;
  actorId: string | null;
  actorEmail: string | null;
  action: string;
  note: string | null;
  metadata: string | null;
  createdAt: Date;
}

interface FindingWithEngagement extends RiskFinding {
  id: string;
  engagementId: string;
  tenantId: string;
  title: string;
  description: string | null;
  evidence: string | null;
  recommendation: string | null;
  impact: string | null;
  controlId: string | null;
  severity: string;
  remediationNote: string | null;
  status: string;
  createdAt: Date;
  updatedAt: Date;
  engagement?: {
    id: string;
    clientName: string;
    projectName: string;
  } | null;
}

function allTenantsRequested(req: AuthRequest): boolean {
  return req.query.all_tenants === 'true';
}

function parseActivityMetadata(raw: string | null): unknown {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function serializeActivity<T extends ActivityRecord>(activity: T): Omit<T, 'metadata'> & { metadata: unknown } {
  return { ...activity, metadata: parseActivityMetadata(activity.metadata) };
}

interface FindingItem extends RiskFinding {
  id: string;
  status: string;
  severity: string;
  risk: FindingRisk;
}

function buildSummary(items: FindingItem[]) {
  const byStatus = Object.fromEntries(REMEDIATION_STATUSES.map((status) => [status, 0])) as Record<RemediationStatus, number>;
  const bySeverity: Record<'Critical' | 'High' | 'Medium' | 'Low', number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const byPriority: Record<PriorityLabel, number> = { P0: 0, P1: 0, P2: 0, P3: 0 };
  let open = 0;
  let overdue = 0;
  let dueSoon = 0;
  let kevListed = 0;

  for (const item of items) {
    const status = isRemediationStatus(item.status) ? item.status : 'open';
    byStatus[status] += 1;
    const severity = normalizeSeverity(item.severity);
    if (severity) bySeverity[severity] += 1;
    if (item.risk.priority.label !== 'closed') byPriority[item.risk.priority.label] += 1;
    if (item.risk.open) open += 1;
    if (item.risk.sla.overdue) overdue += 1;
    if (item.risk.sla.status === 'due_soon') dueSoon += 1;
    if (item.risk.kev?.listed) kevListed += 1;
  }

  return { total: items.length, open, overdue, dueSoon, kevListed, byStatus, bySeverity, byPriority };
}

async function findScopedFinding(req: AuthRequest, id: string, includeEngagement = false) {
  const allTenants = allTenantsRequested(req);
  return db.finding.findFirst({
    where: { id, ...tenantWhere(req.user!, allTenants) },
    ...(includeEngagement
      ? { include: { engagement: { select: { id: true, clientName: true, projectName: true } } } }
      : {}),
  });
}

/* ── GET /api/findings — remediation queue ─────────────────────────────── */
router.get('/', async (req: AuthRequest, res) => {
  const parsed = ListFindingsQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    res.status(400).json({ message: parsed.error.issues[0].message });
    return;
  }
  const query = parsed.data;
  const allTenants = query.all_tenants === 'true';

  const where: Prisma.FindingWhereInput = { ...tenantWhere(req.user!, allTenants) };
  if (query.engagementId) where.engagementId = query.engagementId;
  if (query.status) where.status = query.status;
  if (query.retestStatus) where.retestStatus = query.retestStatus;
  if (query.severity) where.severity = query.severity;
  if (query.owner) where.owner = query.owner;
  if (query.cve) where.cve = query.cve;
  if (query.kev !== undefined) where.kevListed = query.kev === 'true';

  const findings = await db.finding.findMany({
    where,
    include: { engagement: { select: { id: true, clientName: true, projectName: true } } },
    orderBy: { createdAt: 'desc' },
  });

  const now = new Date();
  let items = (findings as FindingWithEngagement[]).map((finding) => withRisk(finding, now)) as (FindingWithEngagement & { risk: FindingRisk })[];
  if (query.overdue !== undefined) {
    const wantOverdue = query.overdue === 'true';
    items = items.filter((item) => item.risk.sla.overdue === wantOverdue);
  }

  if (query.sort === 'created') {
    items.sort((left, right) => right.createdAt.getTime() - left.createdAt.getTime());
  } else if (query.sort === 'due') {
    items.sort((left, right) => (
      left.risk.sla.effectiveDueDate.localeCompare(right.risk.sla.effectiveDueDate)
      || right.risk.priority.score - left.risk.priority.score
      || right.createdAt.getTime() - left.createdAt.getTime()
    ));
  } else {
    items.sort((left, right) => (
      right.risk.priority.score - left.risk.priority.score
      || left.risk.sla.effectiveDueDate.localeCompare(right.risk.sla.effectiveDueDate)
      || right.createdAt.getTime() - left.createdAt.getTime()
    ));
  }

  const summary = buildSummary(items);
  const page = items.slice(query.offset, query.offset + query.limit);

  if (allTenants) {
    await auditLog(req, {
      action: 'finding.list_all_tenants',
      status: 'succeeded',
      actor: req.user,
      metadata: { result_count: items.length, filters: { status: query.status, severity: query.severity, kev: query.kev } },
    });
  }

  res.json({
    items: page,
    total: items.length,
    limit: query.limit,
    offset: query.offset,
    summary,
  });
});

/* ── POST /api/findings/enrich — EPSS/KEV snapshot import ──────────────── */
router.post('/enrich', requireRole('editor'), async (req: AuthRequest, res) => {
  const parsed = ThreatIntelSnapshotSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ message: parsed.error.issues[0].message });
    return;
  }
  const snapshot = parsed.data;
  const allTenants = allTenantsRequested(req);
  const cves = [...new Set([...snapshot.epss.map((entry) => entry.cve), ...snapshot.kev.map((entry) => entry.cve)])];

  const findings = await db.finding.findMany({
    where: { ...tenantWhere(req.user!, allTenants), cve: { in: cves } },
  }) as FindingWithEngagement[];

  let summary;
  try {
    summary = await applyThreatIntelSnapshot({
      snapshot,
      findings: findings as ThreatIntelFinding[],
      actor: { id: req.user!.id, email: req.user!.email },
      source: 'threat-intel',
      now: new Date(),
    });
  } catch (error) {
    if (error instanceof RemediationValidationError) {
      res.status(400).json({ message: error.message });
      return;
    }
    throw error;
  }

  await auditLog(req, {
    action: 'finding.enrich',
    status: 'succeeded',
    actor: req.user,
    metadata: {
      epss_entries: snapshot.epss.length,
      kev_entries: snapshot.kev.length,
      findings_matched: summary.findingsMatched,
      findings_updated: summary.findingsUpdated,
      unmatched_cves: summary.unmatchedCves.length,
    },
  });

  res.json({
    epssEntries: summary.epssEntries,
    kevEntries: summary.kevEntries,
    matchedCves: summary.matchedCves,
    unmatchedCves: summary.unmatchedCves,
    findingsMatched: summary.findingsMatched,
    findingsUpdated: summary.findingsUpdated,
    epssUpdated: summary.epssUpdated,
    kevUpdated: summary.kevUpdated,
    unchanged: summary.unchanged,
  });
});

/* ── GET /api/findings/ticket-providers — provider configuration ──────── */
router.get('/ticket-providers', async (_req: AuthRequest, res) => {
  res.json({ providers: ticketProviderStatus(process.env) });
});

/* ── POST /api/findings/:id/ticket — create a Jira/Linear/GitHub issue ─── */
router.post('/:id/ticket', requireRole('editor'), async (req: AuthRequest, res) => {
  const parsed = FindingTicketCreateSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ message: parsed.error.issues[0].message });
    return;
  }
  const finding = await findScopedFinding(req, req.params.id, true) as FindingWithEngagement | null;
  if (!finding) {
    res.status(404).json({ message: 'Not found' });
    return;
  }
  if (finding.ticketUrl) {
    res.status(409).json({
      message: 'This finding is already linked to a ticket. Update the existing link with PATCH /api/findings/:id.',
      ticketProvider: finding.ticketProvider ?? null,
      ticketKey: finding.ticketKey ?? null,
      ticketUrl: finding.ticketUrl,
    });
    return;
  }

  let provider;
  try {
    provider = resolveTicketProvider(parsed.data.provider, process.env);
  } catch (error) {
    if (error instanceof TicketProviderConfigError) {
      res.status(error.statusCode).json({ message: error.message, missing: error.missing });
      return;
    }
    if (error instanceof TicketError) {
      res.status(error.statusCode).json({ message: error.message });
      return;
    }
    throw error;
  }

  let ticket;
  try {
    ticket = await createTicket(provider, finding);
  } catch (error) {
    if (error instanceof TicketProviderConfigError) {
      res.status(error.statusCode).json({ message: error.message, missing: error.missing });
      return;
    }
    if (error instanceof TicketError) {
      res.status(error.statusCode).json({
        message: error.message,
        provider: error instanceof TicketProviderRequestError ? error.provider : provider,
      });
      return;
    }
    throw error;
  }

  const now = new Date();
  let update: RemediationUpdate;
  try {
    update = prepareRemediationUpdate(
      toRemediationFinding(finding),
      { ticketProvider: ticket.provider, ticketKey: ticket.key, ticketUrl: ticket.url },
      now,
    );
  } catch (error) {
    if (error instanceof RemediationValidationError) {
      res.status(400).json({ message: error.message });
      return;
    }
    throw error;
  }

  const { updated, activity } = await db.$transaction(async (tx) => {
    const updatedFinding = await tx.finding.update({ where: { id: finding.id }, data: update.data }) as FindingWithEngagement;
    const createdActivity = await tx.findingActivity.create({
      data: {
        findingId: finding.id,
        tenantId: finding.tenantId,
        actorId: req.user!.id,
        actorEmail: req.user!.email,
        action: 'ticket.created',
        note: null,
        metadata: JSON.stringify({
          ...update.metadata,
          ticket: {
            provider: ticket.provider,
            key: ticket.key,
            url: ticket.url,
            title: ticket.title,
            truncated: ticket.truncated,
          },
        }),
      },
    }) as ActivityRecord;
    return { updated: updatedFinding, activity: createdActivity };
  });
  const merged = { ...finding, ...updated } as FindingWithEngagement;

  await auditLog(req, {
    action: 'finding.ticket_create',
    status: 'succeeded',
    actor: req.user,
    resourceType: 'finding',
    resourceId: finding.id,
    metadata: {
      engagement_id: finding.engagementId,
      provider: ticket.provider,
      ticket_key: ticket.key,
    },
  });

  res.status(201).json({ ...withRisk(merged, now), activity: serializeActivity(activity), ticket });
});

/* ── GET /api/findings/:id — finding detail + timeline ─────────────────── */
router.get('/:id', async (req: AuthRequest, res) => {
  const allTenants = allTenantsRequested(req);
  const finding = await findScopedFinding(req, req.params.id, true) as FindingWithEngagement | null;
  if (!finding) {
    res.status(404).json({ message: 'Not found' });
    return;
  }
  const activities = await db.findingActivity.findMany({
    where: { findingId: finding.id },
    orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    take: 200,
  }) as ActivityRecord[];

  if (allTenants) {
    await auditLog(req, {
      action: 'finding.read_all_tenants',
      status: 'succeeded',
      actor: req.user,
      resourceType: 'finding',
      resourceId: finding.id,
    });
  }

  res.json({
    ...withRisk(finding),
    activities: activities.map(serializeActivity),
  });
});

/* ── GET /api/findings/:id/activity — remediation audit trail ──────────── */
router.get('/:id/activity', async (req: AuthRequest, res) => {
  const allTenants = allTenantsRequested(req);
  const finding = await findScopedFinding(req, req.params.id) as FindingWithEngagement | null;
  if (!finding) {
    res.status(404).json({ message: 'Not found' });
    return;
  }
  const activities = await db.findingActivity.findMany({
    where: { findingId: finding.id },
    orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    take: 200,
  }) as ActivityRecord[];

  if (allTenants) {
    await auditLog(req, {
      action: 'finding.activity_all_tenants',
      status: 'succeeded',
      actor: req.user,
      resourceType: 'finding',
      resourceId: finding.id,
    });
  }

  res.json({ findingId: finding.id, items: activities.map(serializeActivity) });
});

/* ── PATCH /api/findings/:id — remediation state + risk enrichment ─────── */
router.patch('/:id', requireRole('editor'), async (req: AuthRequest, res) => {
  const parsed = FindingRemediationPatchSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ message: parsed.error.issues[0].message });
    return;
  }
  const finding = await findScopedFinding(req, req.params.id) as FindingWithEngagement | null;
  if (!finding) {
    res.status(404).json({ message: 'Not found' });
    return;
  }

  const now = new Date();
  let update: RemediationUpdate;
  try {
    update = prepareRemediationUpdate(toRemediationFinding(finding), parsed.data, now);
  } catch (error) {
    if (error instanceof RemediationValidationError) {
      res.status(400).json({ message: error.message });
      return;
    }
    throw error;
  }

  if (update.noop) {
    res.json({ ...withRisk(finding, now), activity: null });
    return;
  }

  const { updated, activity } = await db.$transaction(async (tx) => {
    const updatedFinding = await tx.finding.update({ where: { id: finding.id }, data: update.data }) as FindingWithEngagement;
    const createdActivity = await tx.findingActivity.create({
      data: {
        findingId: finding.id,
        tenantId: finding.tenantId,
        actorId: req.user!.id,
        actorEmail: req.user!.email,
        action: update.action ?? 'remediation.updated',
        note: parsed.data.remediationNote ?? null,
        metadata: JSON.stringify(update.metadata),
      },
    }) as ActivityRecord;
    return { updated: updatedFinding, activity: createdActivity };
  });
  const merged = { ...finding, ...updated } as FindingWithEngagement;

  await auditLog(req, {
    action: 'finding.update',
    status: 'succeeded',
    actor: req.user,
    resourceType: 'finding',
    resourceId: finding.id,
    metadata: {
      engagement_id: finding.engagementId,
      changed_fields: Object.keys(update.changes),
      status: merged.status,
      retest_status: merged.retestStatus,
    },
  });

  res.json({ ...withRisk(merged, now), activity: serializeActivity(activity) });
});

/* ── POST /api/findings/:id/retest — record retest outcome ──────────────��� */
router.post('/:id/retest', requireRole('editor'), async (req: AuthRequest, res) => {
  const parsed = FindingRetestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ message: parsed.error.issues[0].message });
    return;
  }
  const finding = await findScopedFinding(req, req.params.id) as FindingWithEngagement | null;
  if (!finding) {
    res.status(404).json({ message: 'Not found' });
    return;
  }

  const now = new Date();
  let update: RemediationUpdate;
  try {
    update = prepareRetestUpdate(toRemediationFinding(finding), parsed.data, now);
  } catch (error) {
    if (error instanceof RemediationValidationError) {
      res.status(400).json({ message: error.message });
      return;
    }
    throw error;
  }

  const { updated, activity } = await db.$transaction(async (tx) => {
    const updatedFinding = await tx.finding.update({ where: { id: finding.id }, data: update.data }) as FindingWithEngagement;
    const createdActivity = await tx.findingActivity.create({
      data: {
        findingId: finding.id,
        tenantId: finding.tenantId,
        actorId: req.user!.id,
        actorEmail: req.user!.email,
        action: update.action ?? (parsed.data.result === 'passed' ? 'retest.passed' : 'retest.failed'),
        note: parsed.data.note ?? null,
        metadata: JSON.stringify(update.metadata),
      },
    }) as ActivityRecord;
    return { updated: updatedFinding, activity: createdActivity };
  });
  const merged = { ...finding, ...updated } as FindingWithEngagement;

  await auditLog(req, {
    action: 'finding.retest',
    status: 'succeeded',
    actor: req.user,
    resourceType: 'finding',
    resourceId: finding.id,
    metadata: {
      engagement_id: finding.engagementId,
      result: parsed.data.result,
      status: merged.status,
    },
  });

  res.json({ ...withRisk(merged, now), activity: serializeActivity(activity) });
});

export default router;
