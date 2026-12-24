import express from 'express';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { mockDb } from '../../test/setup';
import { validateSecurityFindingsBundle } from '../../test/helpers/securityFindings';

process.env.JWT_SECRET = 'test-secret-key-for-jwt-testing-0123456789';

import engagementsRouter from '../routes/engagements';

function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/api/engagements', engagementsRouter);
  return app;
}

function makeToken(userId: string) {
  return jwt.sign(
    { sub: userId, email: `${userId}@example.com`, tenant_id: 'tenant-1', roles: ['editor'] },
    process.env.JWT_SECRET!,
    { expiresIn: '1h', algorithm: 'HS256' },
  );
}

function makeUser(userId: string) {
  return {
    id: userId,
    email: `${userId}@example.com`,
    tenantId: 'tenant-1',
    roles: JSON.stringify(['editor']),
  };
}

const validEngagement = {
  clientName: 'Acme',
  projectName: 'Web Assessment',
  scope: 'https://acme.example.com',
  testingType: 'Black Box',
  methodology: 'OWASP WSTG',
  frameworkId: 'owasp_top10_2021',
  templateId: 'owasp_technical_en',
};

function exportableEngagement() {
  return {
    id: 'eng-export',
    userId: 'user-a',
    tenantId: 'tenant-1',
    ...validEngagement,
    language: 'en',
    logoUrl: null,
    brandColor: null,
    createdAt: new Date('2026-12-01T08:00:00.000Z'),
    updatedAt: new Date('2026-12-03T08:00:00.000Z'),
    findings: [
      {
        id: 'finding-export-1',
        engagementId: 'eng-export',
        tenantId: 'tenant-1',
        title: 'SQL Injection in login',
        severity: 'Critical',
        controlId: 'A03',
        description: 'Login query is injectable.',
        impact: 'Database compromise.',
        evidence: 'POST /login returned a SQL syntax error.',
        recommendation: 'Use parameterized queries.',
        cve: 'CVE-2026-12345',
        status: 'in_progress',
        retestStatus: 'requested',
        owner: 'appsec@acme.example',
        dueDate: new Date('2026-12-15T00:00:00.000Z'),
        remediationNote: 'Patch scheduled.',
        ticketProvider: 'github',
        ticketKey: 'ACME-7',
        ticketUrl: 'https://github.com/acme/portal/issues/7',
        cvssVersion: '4.0',
        cvssScore: 9.3,
        cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
        epssScore: 0.42,
        epssPercentile: 0.91,
        epssUpdatedAt: new Date('2026-12-23T00:00:00.000Z'),
        kevListed: true,
        kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
        kevRansomware: false,
        resolvedAt: null,
        retestedAt: null,
        createdAt: new Date('2026-12-02T10:00:00.000Z'),
        updatedAt: new Date('2026-12-20T10:00:00.000Z'),
      },
    ],
  };
}

describe('engagement authorization and user isolation', () => {
  const app = buildApp();

  beforeEach(() => {
    mockDb.user.findUnique.mockImplementation(async ({ where }) => {
      if (where.id === 'user-a') return makeUser('user-a');
      if (where.id === 'user-b') return makeUser('user-b');
      return null;
    });
  });

  it('lists engagements using an authenticated-user scope', async () => {
    mockDb.engagement.findMany.mockResolvedValueOnce([{ id: 'e1', userId: 'user-a', tenantId: 'tenant-1' }]);

    const res = await request(app)
      .get('/api/engagements')
      .set('Authorization', `Bearer ${makeToken('user-a')}`);

    expect(res.status).toBe(200);
    expect(mockDb.engagement.findMany).toHaveBeenCalledWith({
      where: { tenantId: 'tenant-1' }, orderBy: { createdAt: 'desc' },
    });
  });

  it('denies cross-user engagement reads by querying with id and userId', async () => {
    mockDb.engagement.findFirst.mockResolvedValueOnce(null);

    const res = await request(app)
      .get('/api/engagements/user-b-engagement')
      .set('Authorization', `Bearer ${makeToken('user-a')}`);

    expect(res).toMatchObject({ status: 404, body: { message: 'Not found' } });
    expect(mockDb.engagement.findFirst).toHaveBeenCalledWith({
      where: { id: 'user-b-engagement', tenantId: 'tenant-1' }, include: { findings: true },
    });
  });

  it('denies cross-user engagement deletion without issuing a delete', async () => {
    mockDb.engagement.findFirst.mockResolvedValueOnce(null);

    const res = await request(app)
      .delete('/api/engagements/user-b-engagement')
      .set('Authorization', `Bearer ${makeToken('user-a')}`);

    expect(res.status).toBe(404);
    expect(mockDb.engagement.delete).not.toHaveBeenCalled();
  });

  it('assigns new engagements to the authenticated user', async () => {
    mockDb.engagement.create.mockResolvedValueOnce({ id: 'new-engagement', userId: 'user-a', tenantId: 'tenant-1', ...validEngagement });

    const res = await request(app)
      .post('/api/engagements')
      .set('Authorization', `Bearer ${makeToken('user-a')}`)
      .send(validEngagement);

    expect(res.status).toBe(201);
    expect(mockDb.engagement.create).toHaveBeenCalledWith({
      data: { ...validEngagement, language: 'en', userId: 'user-a', tenantId: 'tenant-1' },
    });
  });

  it('rejects invalid payloads before creating an engagement', async () => {
    const res = await request(app)
      .post('/api/engagements')
      .set('Authorization', `Bearer ${makeToken('user-a')}`)
      .send({ ...validEngagement, logoUrl: 'http://internal.example/logo.png' });

    expect(res.status).toBe(400);
    expect(mockDb.engagement.create).not.toHaveBeenCalled();
  });
});

describe('GET /api/engagements/:id/export/security-findings', () => {
  const app = buildApp();

  beforeEach(() => {
    mockDb.user.findUnique.mockImplementation(async ({ where }) => {
      if (where.id === 'user-a') return makeUser('user-a');
      return null;
    });
  });

  it('exports a valid security-findings v0.1 bundle as a JSON download', async () => {
    const engagement = exportableEngagement();
    mockDb.engagement.findFirst.mockResolvedValueOnce(engagement);

    const res = await request(app)
      .get('/api/engagements/eng-export/export/security-findings')
      .set('Authorization', `Bearer ${makeToken('user-a')}`);

    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toContain('application/json');
    expect(res.headers['content-disposition']).toBe('attachment; filename="vulnboard-eng-export-security-findings.json"');
    expect(mockDb.engagement.findFirst).toHaveBeenCalledWith({
      where: { id: 'eng-export', tenantId: 'tenant-1' },
      include: { findings: { orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] } },
    });

    const bundle = JSON.parse(res.text);
    expect(validateSecurityFindingsBundle(bundle)).toEqual([]);
    expect(bundle.findings[0]).toMatchObject({
      id: 'vulnboard:eng-export:finding-export-1',
      severity: 'critical',
      status: 'in_progress',
      identifiers: { cve: ['CVE-2026-12345'], control_id: 'A03' },
    });
    expect(bundle.attributes.engagement).toMatchObject({ id: 'eng-export', project_name: 'Web Assessment' });
    expect(mockDb.auditLog.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        action: 'engagement.export_security_findings',
        resourceType: 'engagement',
        resourceId: 'eng-export',
        status: 'succeeded',
      }),
    });
  });

  it('returns 404 for an engagement outside the caller tenant', async () => {
    mockDb.engagement.findFirst.mockResolvedValueOnce(null);
    const res = await request(app)
      .get('/api/engagements/someone-elses-engagement/export/security-findings')
      .set('Authorization', `Bearer ${makeToken('user-a')}`);

    expect(res.status).toBe(404);
    expect(mockDb.auditLog.create).not.toHaveBeenCalled();
  });

  it('requires authentication', async () => {
    const res = await request(app).get('/api/engagements/eng-export/export/security-findings');
    expect(res.status).toBe(401);
  });
});
