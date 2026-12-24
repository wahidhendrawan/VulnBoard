import 'express-async-errors';
import express from 'express';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { mockDb } from '../../test/setup';
import findingsRouter from './findings';

process.env.JWT_SECRET = 'test-secret-key-for-jwt-testing-0123456789';

const DAY_MS = 24 * 60 * 60 * 1000;
const now = Date.now();
const daysFromNow = (days: number) => new Date(now + days * DAY_MS);

function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/api/findings', findingsRouter);
  app.use((err: Error & { statusCode?: number }, _req: unknown, res: express.Response, _next: express.NextFunction) => {
    const status = err.statusCode || 500;
    const message = err.statusCode ? err.message : 'Internal server error';
    res.status(status).json({ message });
  });
  return app;
}

function makeToken(userId: string) {
  return jwt.sign(
    { sub: userId, email: `${userId}@example.test`, tenant_id: 'tenant-1', roles: ['editor'] },
    process.env.JWT_SECRET!,
    { expiresIn: '1h', algorithm: 'HS256' },
  );
}

function setUser(userId = 'user-a', roles: string[] = ['editor'], tenantId = 'tenant-1') {
  mockDb.user.findUnique.mockResolvedValue({
    id: userId,
    email: `${userId}@example.test`,
    tenantId,
    roles: JSON.stringify(roles),
  });
}

interface FindingRecord {
  id: string;
  engagementId: string;
  tenantId: string;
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
  engagement?: { id: string; clientName: string; projectName: string };
}

function makeFinding(overrides: Partial<FindingRecord> = {}): FindingRecord {
  return {
    id: 'finding-1',
    engagementId: 'eng-1',
    tenantId: 'tenant-1',
    title: 'SQL Injection',
    severity: 'High',
    controlId: 'A03',
    description: 'SQL injection in login.',
    impact: 'Data exposure.',
    evidence: 'SQL error on login.',
    recommendation: 'Use parameterized queries.',
    cve: null,
    status: 'open',
    retestStatus: 'not_requested',
    owner: null,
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
    createdAt: daysFromNow(-2),
    updatedAt: daysFromNow(-1),
    engagement: { id: 'eng-1', clientName: 'Acme', projectName: 'Portal' },
    ...overrides,
  };
}

function makeActivity(overrides: Record<string, unknown> = {}) {
  return {
    id: 'activity-1',
    findingId: 'finding-1',
    tenantId: 'tenant-1',
    actorId: 'user-a',
    actorEmail: 'user-a@example.test',
    action: 'status.changed',
    note: null,
    metadata: JSON.stringify({ changes: { status: { from: 'open', to: 'in_progress' } } }),
    createdAt: new Date(),
    ...overrides,
  };
}

const app = buildApp();
const auth = (userId = 'user-a') => ({ Authorization: `Bearer ${makeToken(userId)}` });

beforeEach(() => {
  setUser();
  mockDb.finding.findMany.mockReset();
  mockDb.finding.findFirst.mockReset();
  mockDb.finding.update.mockReset();
  mockDb.findingActivity.findMany.mockReset();
  mockDb.findingActivity.create.mockReset();
});

describe('GET /api/findings — remediation queue', () => {
  it('requires authentication', async () => {
    const res = await request(app).get('/api/findings');
    expect(res.status).toBe(401);
  });

  it('returns tenant-scoped findings sorted by priority with a remediation summary', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([
      makeFinding({ id: 'f-critical', severity: 'Critical', status: 'open', kevListed: true, kevDueDate: daysFromNow(5), createdAt: daysFromNow(-1) }),
      makeFinding({ id: 'f-high', severity: 'High', status: 'in_progress', epssScore: 0.5, epssPercentile: 0.8, createdAt: daysFromNow(-20) }),
      makeFinding({
        id: 'f-low',
        severity: 'Low',
        status: 'resolved',
        retestStatus: 'passed',
        createdAt: daysFromNow(-40),
        resolvedAt: daysFromNow(-2),
        retestedAt: daysFromNow(-2),
      }),
    ]);

    const res = await request(app).get('/api/findings').set(auth());

    expect(res.status).toBe(200);
    expect(mockDb.finding.findMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { tenantId: 'tenant-1' },
      include: { engagement: { select: { id: true, clientName: true, projectName: true } } },
    }));
    expect(res.body.items.map((item: { id: string }) => item.id)).toEqual(['f-critical', 'f-high', 'f-low']);
    expect(res.body.items[0].risk).toMatchObject({
      open: true,
      priority: { label: 'P0', score: 100 },
      sla: { status: 'on_track' },
      kev: { listed: true },
    });
    expect(res.body.items[1].risk).toMatchObject({
      open: true,
      priority: { label: 'P1' },
      sla: { status: 'overdue', overdue: true },
      epss: { score: 0.5, percentile: 0.8 },
    });
    expect(res.body.items[2].risk).toMatchObject({ open: false, priority: { label: 'closed' } });
    expect(res.body.summary).toMatchObject({
      total: 3,
      open: 2,
      overdue: 1,
      kevListed: 1,
      byStatus: { open: 1, in_progress: 1, resolved: 1 },
      bySeverity: { Critical: 1, High: 1, Medium: 0, Low: 1 },
      byPriority: { P0: 1, P1: 1, P2: 0, P3: 0 },
    });
    expect(res.body.total).toBe(3);
    expect(res.body.limit).toBe(100);
    expect(res.body.offset).toBe(0);
  });

  it('applies DB filters and in-memory overdue filtering', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([
      makeFinding({ id: 'f-overdue', severity: 'High', status: 'in_progress', createdAt: daysFromNow(-20) }),
      makeFinding({ id: 'f-tracking', severity: 'Medium', status: 'in_progress', createdAt: daysFromNow(-1) }),
    ]);

    const res = await request(app)
      .get('/api/findings?status=in_progress&severity=high&kev=true&overdue=true&sort=due&limit=1&offset=0')
      .set(auth());

    expect(res.status).toBe(200);
    expect(mockDb.finding.findMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { tenantId: 'tenant-1', status: 'in_progress', severity: 'High', kevListed: true },
    }));
    expect(res.body.items.map((item: { id: string }) => item.id)).toEqual(['f-overdue']);
    expect(res.body.total).toBe(1);
    expect(res.body.summary.total).toBe(1);
    expect(res.body.limit).toBe(1);
  });

  it('rejects invalid query parameters', async () => {
    const res = await request(app).get('/api/findings?limit=9999').set(auth());
    expect(res.status).toBe(400);
    expect(mockDb.finding.findMany).not.toHaveBeenCalled();
  });

  it('scopes super-admin all_tenants requests globally and audits them', async () => {
    setUser('super-user', ['super_admin'], 'tenant-0');
    mockDb.finding.findMany.mockResolvedValueOnce([]);

    const res = await request(app).get('/api/findings?all_tenants=true').set(auth('super-user'));

    expect(res.status).toBe(200);
    expect(mockDb.finding.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: {} }));
    expect(mockDb.auditLog.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        action: 'finding.list_all_tenants',
        actorEmail: 'super-user@example.test',
        status: 'succeeded',
      }),
    });
  });
});

describe('GET /api/findings/:id and activity', () => {
  it('returns a finding with risk and its parsed activity timeline', async () => {
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding({ id: 'finding-1' }));
    mockDb.findingActivity.findMany.mockResolvedValueOnce([makeActivity()]);

    const res = await request(app).get('/api/findings/finding-1').set(auth());

    expect(res.status).toBe(200);
    expect(mockDb.finding.findFirst).toHaveBeenCalledWith(expect.objectContaining({
      where: { id: 'finding-1', tenantId: 'tenant-1' },
    }));
    expect(res.body).toMatchObject({ id: 'finding-1', risk: { open: true } });
    expect(res.body.activities).toHaveLength(1);
    expect(res.body.activities[0].metadata).toEqual({ changes: { status: { from: 'open', to: 'in_progress' } } });
  });

  it('returns the activity feed separately and 404s for unknown findings', async () => {
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding());
    mockDb.findingActivity.findMany.mockResolvedValueOnce([makeActivity({ action: 'retest.passed' })]);

    const ok = await request(app).get('/api/findings/finding-1/activity').set(auth());
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({ findingId: 'finding-1' });
    expect(ok.body.items[0].action).toBe('retest.passed');

    mockDb.finding.findFirst.mockResolvedValueOnce(null);
    const missing = await request(app).get('/api/findings/missing/activity').set(auth());
    expect(missing.status).toBe(404);
  });
});

describe('PATCH /api/findings/:id — remediation state', () => {
  it('requires the editor role', async () => {
    setUser('viewer-user', ['viewer']);
    const res = await request(app)
      .patch('/api/findings/finding-1')
      .set(auth('viewer-user'))
      .send({ owner: 'appsec@example.test' });
    expect(res.status).toBe(403);
    expect(mockDb.finding.findFirst).not.toHaveBeenCalled();
  });

  it('rejects unknown fields and empty patches', async () => {
    const unknown = await request(app).patch('/api/findings/finding-1').set(auth()).send({ nim: 'x' });
    expect(unknown.status).toBe(400);
    const empty = await request(app).patch('/api/findings/finding-1').set(auth()).send({});
    expect(empty.status).toBe(400);
    expect(mockDb.finding.findFirst).not.toHaveBeenCalled();
  });

  it('enforces the retest-before-resolve workflow rule', async () => {
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding({ status: 'open' }));

    const res = await request(app)
      .patch('/api/findings/finding-1')
      .set(auth())
      .send({ status: 'resolved' });

    expect(res.status).toBe(400);
    expect(res.body.message).toMatch(/passed retest/);
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });

  it('returns 404 for findings outside the caller tenant', async () => {
    mockDb.finding.findFirst.mockResolvedValueOnce(null);
    const res = await request(app).patch('/api/findings/finding-1').set(auth()).send({ owner: 'appsec@example.test' });
    expect(res.status).toBe(404);
  });

  it('updates a finding, writes an activity row and audits the change', async () => {
    const existing = makeFinding({ status: 'in_progress', owner: null });
    mockDb.finding.findFirst.mockResolvedValueOnce(existing);
    mockDb.finding.update.mockImplementationOnce(async ({ data }: { data: Record<string, unknown> }) => ({ ...existing, ...data }));
    mockDb.findingActivity.create.mockImplementationOnce(async ({ data }: { data: Record<string, unknown> }) => ({
      id: 'activity-new',
      ...data,
      createdAt: new Date(),
    }));

    const res = await request(app)
      .patch('/api/findings/finding-1')
      .set(auth())
      .send({ owner: 'appsec@example.test', ticketUrl: 'https://github.com/acme/portal/issues/7' });

    expect(res.status).toBe(200);
    expect(mockDb.finding.update).toHaveBeenCalledWith({
      where: { id: 'finding-1' },
      data: expect.objectContaining({
        owner: 'appsec@example.test',
        ticketUrl: 'https://github.com/acme/portal/issues/7',
        ticketProvider: 'github',
      }),
    });
    expect(mockDb.findingActivity.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        findingId: 'finding-1',
        tenantId: 'tenant-1',
        actorId: 'user-a',
        action: 'ticket.linked',
      }),
    });
    expect(res.body).toMatchObject({
      id: 'finding-1',
      owner: 'appsec@example.test',
      ticketProvider: 'github',
      risk: { open: true },
      activity: { id: 'activity-new', action: 'ticket.linked' },
    });
    expect(mockDb.auditLog.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        action: 'finding.update',
        resourceType: 'finding',
        resourceId: 'finding-1',
        status: 'succeeded',
      }),
    });
  });

  it('returns a no-op response without writing when nothing changes', async () => {
    const existing = makeFinding({ owner: 'appsec@example.test' });
    mockDb.finding.findFirst.mockResolvedValueOnce(existing);

    const res = await request(app)
      .patch('/api/findings/finding-1')
      .set(auth())
      .send({ owner: 'appsec@example.test' });

    expect(res.status).toBe(200);
    expect(res.body.activity).toBeNull();
    expect(mockDb.finding.update).not.toHaveBeenCalled();
    expect(mockDb.findingActivity.create).not.toHaveBeenCalled();
    expect(mockDb.auditLog.create).not.toHaveBeenCalled();
  });

  it('validates CVSS input through the API', async () => {
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding());
    const bad = await request(app)
      .patch('/api/findings/finding-1')
      .set(auth())
      .send({
        cvssVersion: '4.0',
        cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
        cvssScore: 5.0,
      });
    expect(bad.status).toBe(400);
    expect(bad.body.message).toMatch(/does not match/);
  });
});

describe('POST /api/findings/:id/retest', () => {
  it('resolves a finding on a passed retest and records an activity', async () => {
    const existing = makeFinding({ status: 'in_progress', retestStatus: 'requested' });
    mockDb.finding.findFirst.mockResolvedValueOnce(existing);
    mockDb.finding.update.mockImplementationOnce(async ({ data }: { data: Record<string, unknown> }) => ({ ...existing, ...data }));
    mockDb.findingActivity.create.mockImplementationOnce(async ({ data }: { data: Record<string, unknown> }) => ({
      id: 'activity-retest',
      ...data,
      createdAt: new Date(),
    }));

    const res = await request(app)
      .post('/api/findings/finding-1/retest')
      .set(auth())
      .send({ result: 'passed', note: 'Verified on staging.' });

    expect(res.status).toBe(200);
    expect(mockDb.finding.update).toHaveBeenCalledWith({
      where: { id: 'finding-1' },
      data: expect.objectContaining({
        status: 'resolved',
        retestStatus: 'passed',
        remediationNote: 'Verified on staging.',
        resolvedAt: expect.any(Date),
        retestedAt: expect.any(Date),
      }),
    });
    expect(mockDb.findingActivity.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        action: 'retest.passed',
        note: 'Verified on staging.',
      }),
    });
    expect(res.body).toMatchObject({
      status: 'resolved',
      retestStatus: 'passed',
      risk: { open: false, priority: { label: 'closed' } },
      activity: { action: 'retest.passed' },
    });
    expect(mockDb.auditLog.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        action: 'finding.retest',
        resourceId: 'finding-1',
        status: 'succeeded',
      }),
    });
  });

  it('reopens a finding on a failed retest', async () => {
    const existing = makeFinding({
      status: 'resolved',
      retestStatus: 'passed',
      resolvedAt: daysFromNow(-3),
      retestedAt: daysFromNow(-3),
    });
    mockDb.finding.findFirst.mockResolvedValueOnce(existing);
    mockDb.finding.update.mockImplementationOnce(async ({ data }: { data: Record<string, unknown> }) => ({ ...existing, ...data }));
    mockDb.findingActivity.create.mockImplementationOnce(async ({ data }: { data: Record<string, unknown> }) => ({
      id: 'activity-retest',
      ...data,
      createdAt: new Date(),
    }));

    const res = await request(app)
      .post('/api/findings/finding-1/retest')
      .set(auth())
      .send({ result: 'failed' });

    expect(res.status).toBe(200);
    expect(mockDb.finding.update).toHaveBeenCalledWith({
      where: { id: 'finding-1' },
      data: expect.objectContaining({
        status: 'in_progress',
        retestStatus: 'failed',
        resolvedAt: null,
      }),
    });
    expect(res.body).toMatchObject({ status: 'in_progress', retestStatus: 'failed', activity: { action: 'retest.failed' } });
  });

  it('rejects an invalid retest result and unknown findings', async () => {
    const invalid = await request(app).post('/api/findings/finding-1/retest').set(auth()).send({ result: 'maybe' });
    expect(invalid.status).toBe(400);
    expect(mockDb.finding.findFirst).not.toHaveBeenCalled();

    mockDb.finding.findFirst.mockResolvedValueOnce(null);
    const missing = await request(app).post('/api/findings/missing/retest').set(auth()).send({ result: 'passed' });
    expect(missing.status).toBe(404);
  });
});

describe('POST /api/findings/enrich — EPSS/KEV snapshot', () => {
  const snapshot = {
    epss: [
      { cve: 'CVE-2026-1111', score: 0.42, percentile: 0.91, updatedAt: '2026-12-23' },
      { cve: 'CVE-2026-2222', score: 0.1, percentile: 0.5 },
    ],
    kev: [{ cve: 'CVE-2026-1111', dueDate: '2026-12-30', ransomware: true }],
  };

  it('requires the editor role and a valid snapshot', async () => {
    setUser('viewer-user', ['viewer']);
    const forbidden = await request(app).post('/api/findings/enrich').set(auth('viewer-user')).send(snapshot);
    expect(forbidden.status).toBe(403);

    setUser();
    const invalid = await request(app).post('/api/findings/enrich').set(auth()).send({
      epss: [{ cve: 'not-a-cve', score: 0.5, percentile: 0.5 }],
    });
    expect(invalid.status).toBe(400);
    expect(mockDb.finding.findMany).not.toHaveBeenCalled();
  });

  it('updates matching findings, skips unchanged ones and reports unmatched CVEs', async () => {
    const fresh = makeFinding({ id: 'f-fresh', cve: 'CVE-2026-1111' });
    const unchanged = makeFinding({
      id: 'f-unchanged',
      cve: 'CVE-2026-1111',
      epssScore: 0.42,
      epssPercentile: 0.91,
      epssUpdatedAt: new Date('2026-12-23T00:00:00.000Z'),
      kevListed: true,
      kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
      kevRansomware: true,
    });
    mockDb.finding.findMany.mockResolvedValueOnce([fresh, unchanged]);

    const res = await request(app).post('/api/findings/enrich').set(auth()).send(snapshot);

    expect(res.status).toBe(200);
    expect(mockDb.finding.findMany).toHaveBeenCalledWith({
      where: { tenantId: 'tenant-1', cve: { in: ['CVE-2026-1111', 'CVE-2026-2222'] } },
    });
    expect(mockDb.finding.update).toHaveBeenCalledTimes(1);
    expect(mockDb.finding.update).toHaveBeenCalledWith({
      where: { id: 'f-fresh' },
      data: expect.objectContaining({
        epssScore: 0.42,
        epssPercentile: 0.91,
        kevListed: true,
        kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
        kevRansomware: true,
      }),
    });
    expect(mockDb.findingActivity.create).toHaveBeenCalledTimes(1);
    expect(mockDb.findingActivity.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        findingId: 'f-fresh',
        action: 'risk.enriched',
        metadata: expect.stringContaining('"source":"threat-intel"'),
      }),
    });
    expect(res.body).toMatchObject({
      epssEntries: 2,
      kevEntries: 1,
      matchedCves: ['CVE-2026-1111'],
      unmatchedCves: ['CVE-2026-2222'],
      findingsMatched: 2,
      findingsUpdated: 1,
      epssUpdated: 1,
      kevUpdated: 1,
      unchanged: 1,
    });
    expect(mockDb.auditLog.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        action: 'finding.enrich',
        status: 'succeeded',
      }),
    });
  });

  it('returns zero updates when no finding carries a matching CVE', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([]);
    const res = await request(app).post('/api/findings/enrich').set(auth()).send(snapshot);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      findingsMatched: 0,
      findingsUpdated: 0,
      matchedCves: [],
      unmatchedCves: ['CVE-2026-1111', 'CVE-2026-2222'],
    });
    expect(mockDb.$transaction).toHaveBeenCalled();
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });
});
