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

const TICKET_ENV_KEYS = [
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

const GITHUB_ENV = {
  GITHUB_TICKET_TOKEN: 'ghp_route_test_token',
  GITHUB_TICKET_REPO: 'acme/portal',
};
const JIRA_ENV = {
  JIRA_BASE_URL: 'https://acme.atlassian.net',
  JIRA_EMAIL: 'appsec@acme.test',
  JIRA_API_TOKEN: 'jira-route-token',
  JIRA_PROJECT_KEY: 'SEC',
};

const originalEnv: Record<string, string | undefined> = {};
for (const key of TICKET_ENV_KEYS) originalEnv[key] = process.env[key];
const originalFetch = globalThis.fetch;

function clearTicketEnv(): void {
  for (const key of TICKET_ENV_KEYS) delete process.env[key];
}

function setTicketEnv(values: Record<string, string>): void {
  clearTicketEnv();
  for (const [key, value] of Object.entries(values)) process.env[key] = value;
}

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
    createdAt: daysFromNow(-2),
    updatedAt: daysFromNow(-1),
    engagement: { id: 'eng-1', clientName: 'Acme', projectName: 'Portal' },
    ...overrides,
  };
}

function mockFetchResponse(response: { ok?: boolean; status?: number; body?: unknown }) {
  const fetchMock = jest.fn(async () => ({
    ok: response.ok ?? true,
    status: response.status ?? 200,
    text: async () => JSON.stringify(response.body ?? {}),
  }));
  (globalThis as unknown as { fetch: typeof fetchMock }).fetch = fetchMock;
  return fetchMock;
}

function mockSuccessfulTicketUpdate(finding: FindingRecord, updated: Record<string, unknown>) {
  mockDb.finding.update.mockImplementationOnce(async ({ data }: { data: Record<string, unknown> }) => ({ ...finding, ...data }));
  mockDb.findingActivity.create.mockImplementationOnce(async ({ data }: { data: Record<string, unknown> }) => ({
    id: 'activity-ticket',
    ...data,
    createdAt: new Date('2026-12-24T12:00:00.000Z'),
  }));
  return updated;
}

const app = buildApp();
const auth = (userId = 'user-a') => ({ Authorization: `Bearer ${makeToken(userId)}` });

beforeEach(() => {
  clearTicketEnv();
  setUser();
  mockDb.finding.findFirst.mockReset();
  mockDb.finding.update.mockReset();
  mockDb.findingActivity.create.mockReset();
  mockDb.auditLog.create.mockReset();
  mockDb.auditLog.create.mockResolvedValue({});
});

afterEach(() => {
  (globalThis as unknown as { fetch: typeof originalFetch }).fetch = originalFetch;
  clearTicketEnv();
});

afterAll(() => {
  for (const key of TICKET_ENV_KEYS) {
    if (originalEnv[key] === undefined) delete process.env[key];
    else process.env[key] = originalEnv[key];
  }
  (globalThis as unknown as { fetch: typeof originalFetch }).fetch = originalFetch;
});

describe('GET /api/findings/ticket-providers', () => {
  it('requires authentication', async () => {
    const res = await request(app).get('/api/findings/ticket-providers');
    expect(res.status).toBe(401);
  });

  it('reports providers and missing variables without exposing secrets', async () => {
    const res = await request(app).get('/api/findings/ticket-providers').set(auth());

    expect(res.status).toBe(200);
    expect(res.body.providers).toEqual([
      { provider: 'github', configured: false, missing: ['GITHUB_TICKET_TOKEN', 'GITHUB_TICKET_REPO'] },
      { provider: 'jira', configured: false, missing: ['JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT_KEY'] },
      { provider: 'linear', configured: false, missing: ['LINEAR_API_KEY', 'LINEAR_TEAM_ID'] },
    ]);

    setTicketEnv(GITHUB_ENV);
    const configured = await request(app).get('/api/findings/ticket-providers').set(auth());
    expect(configured.body.providers).toEqual([
      { provider: 'github', configured: true, missing: [] },
      { provider: 'jira', configured: false, missing: ['JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT_KEY'] },
      { provider: 'linear', configured: false, missing: ['LINEAR_API_KEY', 'LINEAR_TEAM_ID'] },
    ]);
    expect(JSON.stringify(configured.body)).not.toContain(GITHUB_ENV.GITHUB_TICKET_TOKEN);
  });
});

describe('POST /api/findings/:id/ticket', () => {
  it('requires the editor role', async () => {
    setUser('viewer-user', ['viewer']);
    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth('viewer-user')).send({});
    expect(res.status).toBe(403);
    expect(mockDb.finding.findFirst).not.toHaveBeenCalled();
  });

  it('rejects unknown fields and unsupported providers', async () => {
    const unknown = await request(app)
      .post('/api/findings/finding-1/ticket')
      .set(auth())
      .send({ provider: 'github', repo: 'attacker/repo' });
    expect(unknown.status).toBe(400);

    const unsupported = await request(app)
      .post('/api/findings/finding-1/ticket')
      .set(auth())
      .send({ provider: 'other' });
    expect(unsupported.status).toBe(400);
    expect(mockDb.finding.findFirst).not.toHaveBeenCalled();
  });

  it('returns 404 for findings outside the caller tenant', async () => {
    mockDb.finding.findFirst.mockResolvedValueOnce(null);
    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth()).send({});
    expect(res.status).toBe(404);
  });

  it('refuses to create a second ticket for an already linked finding', async () => {
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding({
      ticketProvider: 'github',
      ticketKey: '#7',
      ticketUrl: 'https://github.com/acme/portal/issues/7',
    }));
    const fetchMock = mockFetchResponse({ body: {} });

    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth()).send({ provider: 'github' });

    expect(res.status).toBe(409);
    expect(res.body).toMatchObject({
      ticketProvider: 'github',
      ticketKey: '#7',
      ticketUrl: 'https://github.com/acme/portal/issues/7',
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });

  it('returns 503 with the missing variables when no provider is configured', async () => {
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding());

    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth()).send({});

    expect(res.status).toBe(503);
    expect(res.body.message).toMatch(/No ticket provider is configured/);
    expect(res.body.missing).toEqual(expect.arrayContaining(['GITHUB_TICKET_TOKEN', 'JIRA_API_TOKEN', 'LINEAR_API_KEY']));
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });

  it('returns 503 naming the missing variables for an explicitly requested provider', async () => {
    setTicketEnv(GITHUB_ENV);
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding());

    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth()).send({ provider: 'jira' });

    expect(res.status).toBe(503);
    expect(res.body.missing).toEqual(['JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT_KEY']);
    expect(res.body.message).toMatch(/jira/);
  });

  it('asks for an explicit provider when several are configured', async () => {
    setTicketEnv({ ...GITHUB_ENV, ...JIRA_ENV });
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding());

    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth()).send({});

    expect(res.status).toBe(400);
    expect(res.body.message).toMatch(/Multiple ticket providers are configured/);
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });

  it('creates a GitHub issue, links the finding, records the timeline and audits the action', async () => {
    setTicketEnv(GITHUB_ENV);
    const finding = makeFinding();
    mockDb.finding.findFirst.mockResolvedValueOnce(finding);
    mockFetchResponse({ status: 201, body: { number: 42, html_url: 'https://github.com/acme/portal/issues/42' } });
    mockSuccessfulTicketUpdate(finding, {});

    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth()).send({});

    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({
      id: 'finding-1',
      ticketProvider: 'github',
      ticketKey: '#42',
      ticketUrl: 'https://github.com/acme/portal/issues/42',
      risk: { open: true },
      ticket: {
        provider: 'github',
        key: '#42',
        url: 'https://github.com/acme/portal/issues/42',
        title: '[High] SQL Injection',
        truncated: false,
      },
      activity: { id: 'activity-ticket', action: 'ticket.created' },
    });
    expect(mockDb.finding.update).toHaveBeenCalledWith({
      where: { id: 'finding-1' },
      data: expect.objectContaining({
        ticketProvider: 'github',
        ticketKey: '#42',
        ticketUrl: 'https://github.com/acme/portal/issues/42',
      }),
    });
    expect(mockDb.findingActivity.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        findingId: 'finding-1',
        tenantId: 'tenant-1',
        actorId: 'user-a',
        action: 'ticket.created',
        metadata: expect.any(String),
      }),
    });
    const metadata = JSON.parse(mockDb.findingActivity.create.mock.calls[0][0].data.metadata);
    expect(metadata.ticket).toMatchObject({ provider: 'github', key: '#42', url: 'https://github.com/acme/portal/issues/42' });
    expect(metadata.changes).toMatchObject({
      ticketProvider: { from: null, to: 'github' },
      ticketKey: { from: null, to: '#42' },
      ticketUrl: { from: null, to: 'https://github.com/acme/portal/issues/42' },
    });
    expect(mockDb.auditLog.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        action: 'finding.ticket_create',
        resourceType: 'finding',
        resourceId: 'finding-1',
        status: 'succeeded',
        actorEmail: 'user-a@example.test',
      }),
    });
    expect(JSON.stringify(res.body)).not.toContain(GITHUB_ENV.GITHUB_TICKET_TOKEN);
  });

  it('creates a Jira issue when explicitly selected among several providers', async () => {
    setTicketEnv({ ...GITHUB_ENV, ...JIRA_ENV });
    const finding = makeFinding();
    mockDb.finding.findFirst.mockResolvedValueOnce(finding);
    const fetchMock = mockFetchResponse({ status: 201, body: { id: '10001', key: 'SEC-12' } });
    mockSuccessfulTicketUpdate(finding, {});

    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth()).send({ provider: 'jira' });

    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({
      ticketProvider: 'jira',
      ticketKey: 'SEC-12',
      ticketUrl: 'https://acme.atlassian.net/browse/SEC-12',
      ticket: { provider: 'jira', key: 'SEC-12' },
      activity: { action: 'ticket.created' },
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url] = fetchMock.mock.calls[0] as unknown as [string];
    expect(url).toBe('https://acme.atlassian.net/rest/api/2/issue');
  });

  it('returns 502 and leaves the finding untouched when the provider rejects the request', async () => {
    setTicketEnv(GITHUB_ENV);
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding());
    mockFetchResponse({ ok: false, status: 403, body: { message: 'Resource not accessible by integration' } });

    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth()).send({});

    expect(res.status).toBe(502);
    expect(res.body).toMatchObject({ provider: 'github' });
    expect(res.body.message).toMatch(/GitHub rejected the issue creation \(HTTP 403\): Resource not accessible by integration/);
    expect(JSON.stringify(res.body)).not.toContain(GITHUB_ENV.GITHUB_TICKET_TOKEN);
    expect(mockDb.finding.update).not.toHaveBeenCalled();
    expect(mockDb.findingActivity.create).not.toHaveBeenCalled();
    expect(mockDb.auditLog.create).not.toHaveBeenCalledWith(expect.objectContaining({
      data: expect.objectContaining({ action: 'finding.ticket_create' }),
    }));
  });

  it('returns 502 when the provider is unreachable', async () => {
    setTicketEnv(GITHUB_ENV);
    mockDb.finding.findFirst.mockResolvedValueOnce(makeFinding());
    (globalThis as unknown as { fetch: jest.Mock }).fetch = jest.fn(async () => {
      throw new Error('connect ECONNREFUSED');
    });

    const res = await request(app).post('/api/findings/finding-1/ticket').set(auth()).send({});

    expect(res.status).toBe(502);
    expect(res.body.message).toMatch(/Could not reach github/);
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });
});
