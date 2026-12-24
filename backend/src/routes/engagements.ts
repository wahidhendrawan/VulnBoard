import { Router } from 'express';
import { requireAuth, requireRole, AuthRequest, tenantWhere } from '../middleware/auth';
import { EngagementSchema } from '../schemas';
import { db } from '../db';
import { auditLog } from '../services/audit';
import { buildSecurityFindingsBundle, SecurityFindingsExportError } from '../services/securityFindingsExport';

const router = Router();
router.use(requireAuth);

function allTenantsRequested(req: AuthRequest): boolean {
  return req.query.all_tenants === 'true';
}

router.get('/', async (req: AuthRequest, res) => {
  const allTenants = allTenantsRequested(req);
  const engagements = await db.engagement.findMany({
    where: tenantWhere(req.user!, allTenants),
    orderBy: { createdAt: 'desc' },
  });
  if (allTenants) {
    await auditLog(req, {
      action: 'engagement.list_all_tenants',
      status: 'succeeded',
      actor: req.user,
      metadata: { result_count: engagements.length },
    });
  }
  res.json(engagements);
});

router.post('/', requireRole('editor'), async (req: AuthRequest, res) => {
  const parsed = EngagementSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ message: parsed.error.issues[0].message });
    return;
  }

  const engagement = await db.engagement.create({
    data: { ...parsed.data, userId: req.user!.id, tenantId: req.user!.tenantId },
  });
  await auditLog(req, {
    action: 'engagement.create',
    status: 'succeeded',
    actor: req.user,
    resourceType: 'engagement',
    resourceId: engagement.id,
    metadata: { project_name: engagement.projectName },
  });
  res.status(201).json(engagement);
});

router.get('/:id/export/security-findings', async (req: AuthRequest, res) => {
  const allTenants = allTenantsRequested(req);
  const engagement = await db.engagement.findFirst({
    where: { id: req.params.id, ...tenantWhere(req.user!, allTenants) },
    include: { findings: { orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] } },
  });
  if (!engagement) {
    res.status(404).json({ message: 'Not found' });
    return;
  }

  try {
    const bundle = buildSecurityFindingsBundle({ engagement, findings: engagement.findings });
    const safeId = engagement.id.replace(/[^A-Za-z0-9_-]/g, '_');
    await auditLog(req, {
      action: 'engagement.export_security_findings',
      status: 'succeeded',
      actor: req.user,
      resourceType: 'engagement',
      resourceId: engagement.id,
      metadata: {
        finding_count: bundle.findings.length,
        evidence_count: bundle.evidence.length,
        cross_tenant: allTenants,
      },
    });
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="vulnboard-${safeId}-security-findings.json"`);
    res.send(`${JSON.stringify(bundle, null, 2)}\n`);
  } catch (error) {
    if (error instanceof SecurityFindingsExportError) {
      res.status(error.statusCode).json({ message: error.message });
      return;
    }
    throw error;
  }
});

router.get('/:id', async (req: AuthRequest, res) => {
  const allTenants = allTenantsRequested(req);
  const engagement = await db.engagement.findFirst({
    where: { id: req.params.id, ...tenantWhere(req.user!, allTenants) },
    include: { findings: true },
  });
  if (!engagement) {
    res.status(404).json({ message: 'Not found' });
    return;
  }
  if (allTenants) {
    await auditLog(req, {
      action: 'engagement.read_all_tenants',
      status: 'succeeded',
      actor: req.user,
      resourceType: 'engagement',
      resourceId: engagement.id,
    });
  }
  res.json(engagement);
});

router.delete('/:id', requireRole('editor'), async (req: AuthRequest, res) => {
  const allTenants = allTenantsRequested(req);
  const engagement = await db.engagement.findFirst({
    where: { id: req.params.id, ...tenantWhere(req.user!, allTenants) },
  });
  if (!engagement) {
    res.status(404).json({ message: 'Not found' });
    return;
  }

  await db.engagement.delete({ where: { id: engagement.id } });
  await auditLog(req, {
    action: 'engagement.delete',
    status: 'succeeded',
    actor: req.user,
    resourceType: 'engagement',
    resourceId: engagement.id,
    metadata: { project_name: engagement.projectName, cross_tenant: allTenants },
  });
  res.status(204).send();
});

export default router;
