import 'express-async-errors';
import express from 'express';
import request from 'supertest';
import { gzipSync } from 'zlib';
import { mockDb } from '../../test/setup';
import { resetJobLocks } from '../services/jobLock';
import automationRouter from './automation';

const TOKEN = 'service-token-for-tests-0123456789abcdef';
const NOW = new Date('2026-12-25T00:00:00.000Z');
const RESOLVED_AT = new Date('2026-12-24T10:00:00.000Z');
const EPSS_URL = 'https://feeds.example.test/epss_scores-current.csv.gz';
const KEV_URL = 'https://feeds.example.test/known_exploited_vulnerabilities.json';
const EPSS_CSV = [
  '#model_version:v2026.06.15,score_date:2026-12-24T12:00:00Z',
  'cve,epss,percentile',
  'CVE-2026-1111,0.42,0.91',
  '',
].join('\n');
const EPSS_GZ = gzipSync(Buffer.from(EPSS_CSV, 'utf8'));
const KEV_JSON = JSON.stringify({
  vulnerabilities: [{ cveID: 'CVE-2026-1111', dueDate: '2026-12-30', knownRansomwareCampaignUse: 'Known' }],
});

const ENV_KEYS = [
  'VULNBOARD_SERVICE_TOKEN',
  'THREAT_INTEL_EPSS_URL',
  'THREAT_INTEL_KEV_URL',
  'THREAT_INTEL_ALLOW_HTTP',
  'THREAT_INTEL_REFRESH_TENANT',
  'THREAT_INTEL_CLEAR_STALE_KEV',
  'THREAT_INTEL_MAX_FEED_BYTES',
  'GITHUB_TICKET_TOKEN',
  'GITHUB_TICKET_REPO',
  'JIRA_BASE_URL',
  'JIRA_EMAIL',
  'JIRA_API_TOKEN',
  'JIRA_PROJECT_KEY',
  'JIRA_ISSUE_TYPE',
  'JIRA_ALLOW_HTTP',
  'LINEAR_API_KEY',
  'LINEAR_TEAM_ID',
  'VULNBOARD_PUBLIC_URL',
] as const;
const originalEnv: Record<string, string | undefined> = {};
for (const key of ENV_KEYS) originalEnv[key] = process.env[key];
const originalFetch = globalThis.fetch;

function clearEnv(): void {
  for (const key of ENV_KEYS) delete process.env[key];
}

function setEnv(values: Record<string, string>): void {
  clearEnv();
  for (const [key, value] of Object.entries(values)) process.env[key] = value;
}

function response(body: Buffer | string | object, status = 200) {
  const buffer = Buffer.isBuffer(body)
    ? body
    : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
  return {
    ok: status >= 200 && status < 300,
    status,
    arrayBuffer: async () => buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength) as ArrayBuffer,
    text: async () => buffer.toString('utf8'),
  };
}

function mockFetch(handler: (url: string, init?: { method?: string }) => ReturnType<typeof response> | Error) {
  const fetchMock = jest.fn(async (url: string, init?: { method?: string }) => {
    const result = handler(url, init);
    if (result instanceof Error) throw result;
    return result;
  });
  (globalThis as unknown as { fetch: typeof fetchMock }).fetch = fetchMock;
  return fetchMock;
}

function defaultFetch(url: string, init?: { method?: string }) {
  if (url === EPSS_URL) return response(EPSS_GZ);
  if (url === KEV_URL) return response(KEV_JSON);
  if (url === 'https://api.github.com/repos/acme/portal/issues/42') {
    if (init?.method === 'PATCH') return response({ state: 'closed' });
    return response({ state: 'open' });
  }
  if (url === 'https://api.github.com/repos/acme/portal/issues/42/comments') {
    return response({ id: 9001 }, 201);
  }
  throw new Error(`Unexpected fetch: ${url}`);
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
    cve: 'CVE-2026-1111',
    status: 'resolved',
    retestStatus: 'passed',
    owner: 'appsec@acme.test',
    dueDate: null,
    remediationNote: null,
    ticketProvider: 'github',
    ticketKey: '#42',
    ticketUrl: 'https://github.com/acme/portal/issues/42',
    cvssVersion: null,
    cvssScore: null,
    cvssVector: null,
    epssScore: null,
    epssPercentile: null,
    epssUpdatedAt: null,
    kevListed: false,
    kevDueDate: null,
    kevRansomware: false,
    resolvedAt: RESOLVED_AT,
    retestedAt: RESOLVED_AT,
    createdAt: new Date('2026-12-20T00:00:00.000Z'),
    updatedAt: new Date('2026-12-24T10:00:00.000Z'),
    ...overrides,
  };
}

function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/api/automation', automationRouter);
  app.use((err: Error & { statusCode?: number }, _req: unknown, res: express.Response, _next: express.NextFunction) => {
    const status = err.statusCode || 500;
    const message = err.statusCode ? err.message : 'Internal server error';
    res.status(status).json({ message });
  });
  return app;
}

const app = buildApp();
const authHeader = `Bearer ${TOKEN}`;

beforeEach(() => {
  resetJobLocks();
  clearEnv();
  process.env.VULNBOARD_SERVICE_TOKEN = TOKEN;
  mockDb.finding.findMany.mockReset();
  mockDb.finding.update.mockReset();
  mockDb.findingActivity.findMany.mockReset();
  mockDb.findingActivity.create.mockReset();
  mockDb.auditLog.create.mockReset();
  mockDb.auditLog.create.mockResolvedValue({});
  mockDb.findingActivity.findMany.mockResolvedValue([]);
  mockDb.$transaction.mockImplementation(async (callback: (tx: typeof mockDb) => unknown) => callback(mockDb));
  (globalThis as unknown as { fetch: typeof originalFetch }).fetch = originalFetch;
});

afterEach(() => {
  (globalThis as unknown as { fetch: typeof originalFetch }).fetch = originalFetch;
});

afterAll(() => {
  for (const key of ENV_KEYS) {
    if (originalEnv[key] === undefined) delete process.env[key];
    else process.env[key] = originalEnv[key];
  }
  (globalThis as unknown as { fetch: typeof originalFetch }).fetch = originalFetch;
});

describe('automation authentication', () => {
  it('answers 503 for both endpoints when VULNBOARD_SERVICE_TOKEN is not safely configured', async () => {
    delete process.env.VULNBOARD_SERVICE_TOKEN;
    const refresh = await request(app).post('/api/automation/threat-intel/refresh').set('Authorization', authHeader).send({});
    expect(refresh.status).toBe(503);
    const sync = await request(app).post('/api/automation/tickets/sync').set('Authorization', authHeader).send({});
    expect(sync.status).toBe(503);
    expect(mockDb.finding.findMany).not.toHaveBeenCalled();
  });

  it('rejects missing or wrong tokens with 401 before touching the database', async () => {
    const missing = await request(app).post('/api/automation/threat-intel/refresh').send({});
    expect(missing.status).toBe(401);
    const wrong = await request(app).post('/api/automation/tickets/sync').set('Authorization', 'Bearer nope').send({});
    expect(wrong.status).toBe(401);
    expect(JSON.stringify(wrong.body)).not.toContain(TOKEN);
    expect(mockDb.finding.findMany).not.toHaveBeenCalled();
  });
});

describe('POST /api/automation/threat-intel/refresh', () => {
  it('refreshes all tenants, audits the run and never echoes feed URLs or tokens', async () => {
    setEnv({
      VULNBOARD_SERVICE_TOKEN: TOKEN,
      THREAT_INTEL_EPSS_URL: EPSS_URL,
      THREAT_INTEL_KEV_URL: KEV_URL,
    });
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    const fetchMock = mockFetch(defaultFetch);

    const res = await request(app)
      .post('/api/automation/threat-intel/refresh')
      .set('Authorization', authHeader)
      .send({});

    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(res.body).toMatchObject({
      tenantId: null,
      findingsInScope: 1,
      findingsMatched: 1,
      findingsUpdated: 1,
      epssUpdated: 1,
      kevUpdated: 1,
      feedEntries: { epss: 1, kev: 1 },
    });
    expect(mockDb.finding.update).toHaveBeenCalledWith({
      where: { id: 'finding-1' },
      data: expect.objectContaining({
        epssScore: 0.42,
        kevListed: true,
        kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
        kevRansomware: true,
      }),
    });
    expect(mockDb.findingActivity.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        findingId: 'finding-1',
        action: 'risk.enriched',
        metadata: expect.stringContaining('"source":"threat-intel-refresh"'),
      }),
    });

    const audits = mockDb.auditLog.create.mock.calls.map((call: Array<{ data: Record<string, unknown> }>) => call[0].data);
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({
      action: 'finding.enrich_refresh',
      status: 'succeeded',
      tenantId: 'tenant-1',
      actorSub: 'automation:service-token',
      actorEmail: 'automation:service-token',
    });
    expect(JSON.parse(String(audits[0].metadata))).toMatchObject({ trigger: 'automation', findings_in_scope: 1 });
    expect(JSON.stringify(res.body)).not.toContain(TOKEN);
    expect(JSON.stringify(res.body)).not.toContain('feeds.example.test');
    expect(JSON.stringify(audits)).not.toContain('feeds.example.test');
  });

  it('rejects request bodies and reports feed failures with a sanitized 502', async () => {
    setEnv({
      VULNBOARD_SERVICE_TOKEN: TOKEN,
      THREAT_INTEL_EPSS_URL: EPSS_URL,
      THREAT_INTEL_KEV_URL: KEV_URL,
    });
    const invalid = await request(app)
      .post('/api/automation/threat-intel/refresh')
      .set('Authorization', authHeader)
      .send({ tenantId: 'tenant-1' });
    expect(invalid.status).toBe(400);
    expect(mockDb.finding.findMany).not.toHaveBeenCalled();

    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    mockFetch((url) => {
      if (url === EPSS_URL) return response(EPSS_GZ);
      return response('upstream error', 503);
    });
    const failed = await request(app)
      .post('/api/automation/threat-intel/refresh')
      .set('Authorization', authHeader)
      .send({});
    expect(failed.status).toBe(502);
    expect(failed.body).toEqual({ message: 'The KEV feed request failed (HTTP 503).' });
    expect(mockDb.finding.update).not.toHaveBeenCalled();
    expect(mockDb.auditLog.create).not.toHaveBeenCalled();
  });

  it('ignores scheduler tenant scoping and always refreshes every tenant', async () => {
    setEnv({
      VULNBOARD_SERVICE_TOKEN: TOKEN,
      THREAT_INTEL_EPSS_URL: EPSS_URL,
      THREAT_INTEL_KEV_URL: KEV_URL,
      THREAT_INTEL_REFRESH_TENANT: 'tenant-1',
    });
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    mockFetch(defaultFetch);

    const res = await request(app)
      .post('/api/automation/threat-intel/refresh')
      .set('Authorization', authHeader)
      .send({});

    expect(res.status).toBe(200);
    expect(res.body.tenantId).toBeNull();
    expect(mockDb.finding.findMany).toHaveBeenCalledWith({ where: { cve: { not: null } } });
  });
});

describe('POST /api/automation/tickets/sync', () => {
  const githubEnv = {
    VULNBOARD_SERVICE_TOKEN: TOKEN,
    GITHUB_TICKET_TOKEN: 'ghp_sync_token',
    GITHUB_TICKET_REPO: 'acme/portal',
  };

  it('polls and auto-closes linked tickets, records the timeline and audits the run', async () => {
    setEnv(githubEnv);
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    mockFetch(defaultFetch);

    const res = await request(app)
      .post('/api/automation/tickets/sync')
      .set('Authorization', authHeader)
      .send({ autoClose: true, comment: true });

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      tenantId: null,
      autoClose: true,
      comment: true,
      linkedFindings: 1,
      stateSynced: 1,
      commentsPosted: 1,
      autoClosed: 1,
      failed: 0,
    });
    expect(mockDb.findingActivity.create).toHaveBeenCalledTimes(3);
    expect(mockDb.findingActivity.create.mock.calls.map((call: Array<{ data: { action: string } }>) => call[0].data.action))
      .toEqual(['ticket.synced', 'ticket.commented', 'ticket.auto_closed']);
    const audits = mockDb.auditLog.create.mock.calls.map((call: Array<{ data: Record<string, unknown> }>) => call[0].data);
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({
      action: 'finding.ticket_sync',
      status: 'succeeded',
      tenantId: 'tenant-1',
      actorSub: 'automation:service-token',
    });
    expect(JSON.parse(String(audits[0].metadata))).toMatchObject({ trigger: 'automation', auto_closed: 1 });
    expect(JSON.stringify(res.body)).not.toContain('ghp_sync_token');
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });

  it('defaults auto-close and comments to enabled and validates the request body', async () => {
    setEnv(githubEnv);
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    mockFetch(defaultFetch);
    const res = await request(app)
      .post('/api/automation/tickets/sync')
      .set('Authorization', authHeader)
      .send({});
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ autoClose: true, comment: true, autoClosed: 1 });

    const unknown = await request(app)
      .post('/api/automation/tickets/sync')
      .set('Authorization', authHeader)
      .send({ provider: 'github', repo: 'attacker/repo' });
    expect(unknown.status).toBe(400);

    const unsupported = await request(app)
      .post('/api/automation/tickets/sync')
      .set('Authorization', authHeader)
      .send({ provider: 'other' });
    expect(unsupported.status).toBe(400);
  });

  it('reports no-configured-provider as a skipped no-op and 503 for a requested unconfigured provider', async () => {
    setEnv({ VULNBOARD_SERVICE_TOKEN: TOKEN });
    const skipped = await request(app)
      .post('/api/automation/tickets/sync')
      .set('Authorization', authHeader)
      .send({});
    expect(skipped.status).toBe(200);
    expect(skipped.body).toMatchObject({ skipped: 'no-configured-provider', linkedFindings: 0 });
    expect(mockDb.finding.findMany).not.toHaveBeenCalled();

    setEnv(githubEnv);
    const missing = await request(app)
      .post('/api/automation/tickets/sync')
      .set('Authorization', authHeader)
      .send({ provider: 'jira' });
    expect(missing.status).toBe(503);
    expect(missing.body).toMatchObject({ missing: ['JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT_KEY'] });
    expect(mockDb.finding.findMany).not.toHaveBeenCalled();
  });

  it('ignores TICKET_SYNC_TENANT and always polls every tenant', async () => {
    setEnv({ ...githubEnv, TICKET_SYNC_TENANT: 'tenant-1' });
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    mockFetch(defaultFetch);

    const res = await request(app)
      .post('/api/automation/tickets/sync')
      .set('Authorization', authHeader)
      .send({});

    expect(res.status).toBe(200);
    expect(res.body.tenantId).toBeNull();
    expect(mockDb.finding.findMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { ticketUrl: { not: null } },
    }));
  });
});
