import { mockDb } from '../../test/setup';
import { resetJobLocks } from './jobLock';
import {
  buildTicketSyncComment,
  redactTicketSecrets,
  resolveTicketSyncSchedulerConfig,
  startTicketSyncScheduler,
  syncTickets,
  ticketClosureKey,
  TicketSyncBusyError,
  type TicketSyncFinding,
  type TicketSyncSummary,
} from './ticketSync';
import {
  TicketProviderConfigError,
  type FetchLike,
} from './ticketProviders';

const NOW = new Date('2026-12-25T00:00:00.000Z');
const RESOLVED_AT = new Date('2026-12-24T10:00:00.000Z');
const RESOLVED_CLOSURE = `resolved:${RESOLVED_AT.toISOString()}`;

const GITHUB_ENV = {
  GITHUB_TICKET_TOKEN: 'ghp_sync_token',
  GITHUB_TICKET_REPO: 'acme/portal',
};
const JIRA_ENV = {
  JIRA_BASE_URL: 'https://acme.atlassian.net/',
  JIRA_EMAIL: 'appsec@acme.test',
  JIRA_API_TOKEN: 'jira-sync-token',
  JIRA_PROJECT_KEY: 'SEC',
};
const LINEAR_ENV = {
  LINEAR_API_KEY: 'lin_sync_key',
  LINEAR_TEAM_ID: 'team-123',
};
const GITHUB_TICKET_URL = 'https://github.com/acme/portal/issues/42';
const JIRA_TICKET_URL = 'https://acme.atlassian.net/browse/SEC-12';
const LINEAR_TICKET_URL = 'https://linear.app/acme/issue/ENG-42/sql-injection';

function makeFinding(overrides: Partial<TicketSyncFinding> = {}): TicketSyncFinding {
  return {
    id: 'finding-1',
    tenantId: 'tenant-1',
    title: 'SQL Injection',
    severity: 'High',
    status: 'resolved',
    retestStatus: 'passed',
    owner: 'appsec@acme.test',
    cve: 'CVE-2026-12345',
    dueDate: null,
    createdAt: new Date('2026-12-20T00:00:00.000Z'),
    updatedAt: new Date('2026-12-24T10:00:00.000Z'),
    resolvedAt: RESOLVED_AT,
    retestedAt: RESOLVED_AT,
    cvssVersion: '4.0',
    cvssScore: 9.3,
    cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    epssScore: 0.42,
    epssPercentile: 0.91,
    epssUpdatedAt: new Date('2026-12-24T12:00:00.000Z'),
    kevListed: true,
    kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
    kevRansomware: true,
    ticketProvider: 'github',
    ticketKey: '#42',
    ticketUrl: GITHUB_TICKET_URL,
    ...overrides,
  };
}

type FetchCall = { url: string; method?: string; headers?: Record<string, string>; body?: string };
type FetchHandlerResult = { ok?: boolean; status?: number; body?: unknown };

function fakeFetch(handler: (call: FetchCall) => FetchHandlerResult | Error) {
  const calls: FetchCall[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    const call: FetchCall = { url, method: init?.method, headers: init?.headers, body: init?.body };
    calls.push(call);
    const result = handler(call);
    if (result instanceof Error) throw result;
    return {
      ok: result.ok ?? true,
      status: result.status ?? 200,
      text: async () => (typeof result.body === 'string' ? result.body : JSON.stringify(result.body ?? {})),
    };
  };
  return { fetchImpl, calls };
}

function makeActivity(overrides: {
  id: string;
  findingId?: string;
  action: string;
  metadata?: unknown;
  createdAt?: Date;
}) {
  return {
    id: overrides.id,
    findingId: overrides.findingId ?? 'finding-1',
    action: overrides.action,
    metadata: overrides.metadata === undefined ? null : JSON.stringify(overrides.metadata),
    createdAt: overrides.createdAt ?? new Date('2026-12-24T12:00:00.000Z'),
  };
}

function autoClosedHistory(findingId = 'finding-1') {
  return [
    makeActivity({
      id: 'a3',
      findingId,
      action: 'ticket.auto_closed',
      metadata: { closure: RESOLVED_CLOSURE, remote: { state: 'closed', closed: true } },
      createdAt: new Date('2026-12-24T12:02:00.000Z'),
    }),
    makeActivity({
      id: 'a2',
      findingId,
      action: 'ticket.commented',
      metadata: { closure: RESOLVED_CLOSURE },
      createdAt: new Date('2026-12-24T12:01:00.000Z'),
    }),
    makeActivity({
      id: 'a1',
      findingId,
      action: 'ticket.synced',
      metadata: { remote: { state: 'open', closed: false } },
      createdAt: new Date('2026-12-24T12:00:00.000Z'),
    }),
  ];
}

function createdActivities(): Array<Record<string, unknown>> {
  return mockDb.findingActivity.create.mock.calls.map(
    (call: Array<{ data: Record<string, unknown> }>) => call[0].data,
  );
}

function createdAudits(): Array<Record<string, unknown>> {
  return mockDb.auditLog.create.mock.calls.map(
    (call: Array<{ data: Record<string, unknown> }>) => call[0].data,
  );
}

beforeEach(() => {
  resetJobLocks();
  mockDb.finding.findMany.mockReset();
  mockDb.finding.update.mockReset();
  mockDb.findingActivity.findMany.mockReset();
  mockDb.findingActivity.create.mockReset();
  mockDb.auditLog.create.mockReset();
  mockDb.auditLog.create.mockResolvedValue({});
  mockDb.findingActivity.findMany.mockResolvedValue([]);
});

/* ── Comment builder and helpers ───────────────────────────────────────── */

describe('ticket sync helpers', () => {
  it('builds a remediation-update comment with risk context and a backlink', () => {
    const comment = buildTicketSyncComment(makeFinding(), {
      now: NOW,
      publicUrl: 'https://vulnboard.acme.test',
      closing: true,
    });
    expect(comment.truncated).toBe(false);
    expect(comment.body).toContain('### VulnBoard remediation update');
    expect(comment.body).toContain('Finding **SQL Injection** is now **resolved** in VulnBoard (retest: passed).');
    expect(comment.body).toContain('| Priority | closed |');
    expect(comment.body).toContain('| Owner | appsec@acme.test |');
    expect(comment.body).toContain('| CVE | CVE-2026-12345 |');
    expect(comment.body).toContain('| Effective due date | 2026-12-30 (kev) |');
    expect(comment.body).toContain('https://vulnboard.acme.test/remediation?finding=finding-1');
    expect(comment.body).toContain('closed automatically because the finding is closed in VulnBoard');
    expect(comment.body).not.toContain('ghp_sync_token');
    // Evidence/description are deliberately not posted to the ticket.
    expect(comment.body).not.toContain('evidence');
  });

  it('renders the comment-only wording, escapes table values and caps the title', () => {
    const comment = buildTicketSyncComment(
      makeFinding({
        title: `Pipe | title ${'x'.repeat(300)}`,
        owner: 'team\\ops|platform',
        status: 'false_positive',
        resolvedAt: null,
      }),
      { now: NOW, closing: false },
    );
    expect(comment.body).toContain('left open for your workflow');
    expect(comment.body).toContain('| Owner | team\\\\ops\\|platform |');
    const titleLine = comment.body.split('\n').find((line) => line.startsWith('Finding **'));
    const title = titleLine?.slice('Finding **'.length, titleLine.indexOf('** is now'));
    expect(title).toBeDefined();
    expect(title!.length).toBeLessThanOrEqual(250);
    expect(title!.endsWith('…')).toBe(true);
    expect(comment.body).not.toContain('closed automatically');
  });

  it('derives a stable closure key and redacts provider secrets from messages', () => {
    expect(ticketClosureKey(makeFinding())).toBe(RESOLVED_CLOSURE);
    expect(ticketClosureKey(makeFinding({ status: 'accepted', resolvedAt: null }))).toBe('accepted');
    expect(ticketClosureKey(makeFinding({ status: 'resolved', resolvedAt: null }))).toBe('resolved');

    const env = { ...GITHUB_ENV, ...JIRA_ENV, ...LINEAR_ENV };
    const basic = Buffer.from(`${JIRA_ENV.JIRA_EMAIL}:${JIRA_ENV.JIRA_API_TOKEN}`).toString('base64');
    const redacted = redactTicketSecrets(
      `token=${GITHUB_ENV.GITHUB_TICKET_TOKEN} basic=${basic} linear=${LINEAR_ENV.LINEAR_API_KEY} jira=${JIRA_ENV.JIRA_API_TOKEN}`,
      env,
    );
    expect(redacted).not.toContain(GITHUB_ENV.GITHUB_TICKET_TOKEN);
    expect(redacted).not.toContain(LINEAR_ENV.LINEAR_API_KEY);
    expect(redacted).not.toContain(JIRA_ENV.JIRA_API_TOKEN);
    expect(redacted).not.toContain(basic);
    expect(redacted).toContain('[REDACTED]');
  });
});

/* ── GitHub sync ───────────────────────────────────────────────────────── */

describe('syncTickets — GitHub', () => {
  it('records the remote state, comments and auto-closes a resolved finding ticket', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    const { fetchImpl, calls } = fakeFetch((call) => {
      if (call.method === 'GET') return { body: { state: 'open' } };
      if (call.method === 'POST') return { status: 201, body: { id: 9001 } };
      return { body: { state: 'closed' } };
    });

    const summary = await syncTickets({
      env: GITHUB_ENV,
      fetchImpl,
      now: NOW,
      audit: { trigger: 'test', actorSub: 'automation:ticket-sync' },
    });

    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      `GET https://api.github.com/repos/acme/portal/issues/42`,
      `POST https://api.github.com/repos/acme/portal/issues/42/comments`,
      `PATCH https://api.github.com/repos/acme/portal/issues/42`,
    ]);
    expect(calls[0].headers).toMatchObject({
      Authorization: 'Bearer ghp_sync_token',
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    });
    expect(JSON.parse(String(calls[1].body)).body).toContain('SQL Injection');
    expect(JSON.parse(String(calls[1].body)).body).toContain('closed automatically');
    expect(JSON.parse(String(calls[2].body))).toEqual({ state: 'closed' });

    const activities = createdActivities();
    expect(activities.map((data) => data.action)).toEqual(['ticket.synced', 'ticket.commented', 'ticket.auto_closed']);
    expect(activities[0]).toMatchObject({
      findingId: 'finding-1',
      tenantId: 'tenant-1',
      actorId: null,
      actorEmail: 'automation:ticket-sync',
      action: 'ticket.synced',
    });
    expect(JSON.parse(String(activities[0].metadata))).toMatchObject({
      source: 'ticket-sync',
      ticket: { provider: 'github', key: '#42', url: GITHUB_TICKET_URL },
      remote: { state: 'open', closed: false },
      previousState: null,
    });
    expect(JSON.parse(String(activities[1].metadata))).toMatchObject({
      ticket: { provider: 'github', key: '#42' },
      closure: RESOLVED_CLOSURE,
      truncated: false,
    });
    expect(JSON.parse(String(activities[2].metadata))).toMatchObject({
      ticket: { provider: 'github', key: '#42' },
      closure: RESOLVED_CLOSURE,
      remote: { state: 'closed', closed: true },
    });

    expect(summary).toMatchObject({
      syncedAt: NOW.toISOString(),
      tenantId: null,
      autoClose: true,
      comment: true,
      findingsScanned: 1,
      linkedFindings: 1,
      skippedUnsupportedProvider: 0,
      skippedUnconfiguredProvider: 0,
      skippedWrongTarget: 0,
      remoteOpen: 1,
      remoteClosed: 0,
      remoteClosedOpenFindings: 0,
      stateSynced: 1,
      commentsPosted: 1,
      autoClosed: 1,
      failed: 0,
      errors: [],
    });
    expect(summary.providers.configured).toEqual(['github']);
    expect(summary.providers.unconfigured).toEqual(['jira', 'linear']);
    expect(summary.byTenant).toEqual({
      'tenant-1': { linkedFindings: 1, stateSynced: 1, commentsPosted: 1, autoClosed: 1, failed: 0 },
    });
    expect(JSON.stringify(summary)).not.toContain(GITHUB_ENV.GITHUB_TICKET_TOKEN);

    const audits = createdAudits();
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({
      action: 'finding.ticket_sync',
      status: 'succeeded',
      tenantId: 'tenant-1',
      actorSub: 'automation:ticket-sync',
    });
    expect(JSON.parse(String(audits[0].metadata))).toMatchObject({
      trigger: 'test',
      auto_close: true,
      comment: true,
      comments_posted: 1,
      auto_closed: 1,
    });
    expect(mockDb.finding.findMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { ticketUrl: { not: null } },
    }));
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });

  it('is idempotent: a second poll after auto-close only reads the ticket', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    mockDb.findingActivity.findMany.mockResolvedValueOnce(autoClosedHistory());
    const { fetchImpl, calls } = fakeFetch(() => ({ body: { state: 'closed' } }));

    const summary = await syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW });

    expect(calls).toHaveLength(1);
    expect(calls[0].method).toBe('GET');
    expect(mockDb.findingActivity.create).not.toHaveBeenCalled();
    // The poll is still audited for the tenant so no-op runs remain traceable.
    expect(createdAudits()).toHaveLength(1);
    expect(JSON.parse(String(createdAudits()[0].metadata))).toMatchObject({
      state_synced: 0,
      comments_posted: 0,
      auto_closed: 0,
    });
    expect(summary).toMatchObject({
      stateSynced: 0,
      commentsPosted: 0,
      autoClosed: 0,
      remoteClosed: 1,
      failed: 0,
    });
  });

  it('prefers an auto-close over a state sync recorded in the same millisecond', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    const at = new Date('2026-12-24T12:00:00.000Z');
    mockDb.findingActivity.findMany.mockResolvedValueOnce([
      makeActivity({
        id: 'a2',
        action: 'ticket.synced',
        metadata: { remote: { state: 'open', closed: false } },
        createdAt: at,
      }),
      makeActivity({
        id: 'a1',
        action: 'ticket.auto_closed',
        metadata: { closure: RESOLVED_CLOSURE, remote: { state: 'closed', closed: true } },
        createdAt: at,
      }),
    ]);
    const { fetchImpl, calls } = fakeFetch(() => ({ body: { state: 'closed' } }));
    const summary = await syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW });
    expect(calls).toHaveLength(1);
    expect(mockDb.findingActivity.create).not.toHaveBeenCalled();
    expect(summary).toMatchObject({ stateSynced: 0, autoClosed: 0, failed: 0 });
  });

  it('retries only the close when a previous run posted the comment but closing failed', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    mockDb.findingActivity.findMany.mockResolvedValueOnce([
      makeActivity({
        id: 'a2',
        action: 'ticket.commented',
        metadata: { closure: RESOLVED_CLOSURE },
        createdAt: new Date('2026-12-24T12:01:00.000Z'),
      }),
      makeActivity({
        id: 'a1',
        action: 'ticket.synced',
        metadata: { remote: { state: 'open', closed: false } },
        createdAt: new Date('2026-12-24T12:00:00.000Z'),
      }),
    ]);
    const { fetchImpl, calls } = fakeFetch((call) => {
      if (call.method === 'GET') return { body: { state: 'open' } };
      return { body: { state: 'closed' } };
    });

    const summary = await syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW });

    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      'GET https://api.github.com/repos/acme/portal/issues/42',
      'PATCH https://api.github.com/repos/acme/portal/issues/42',
    ]);
    expect(createdActivities().map((data) => data.action)).toEqual(['ticket.auto_closed']);
    expect(summary).toMatchObject({ stateSynced: 0, commentsPosted: 0, autoClosed: 1, failed: 0 });
  });

  it('comments without closing when autoClose is disabled', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    const { fetchImpl, calls } = fakeFetch((call) => {
      if (call.method === 'GET') return { body: { state: 'open' } };
      return { status: 201, body: { id: 9001 } };
    });

    const summary = await syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW, autoClose: false, comment: true });

    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      'GET https://api.github.com/repos/acme/portal/issues/42',
      'POST https://api.github.com/repos/acme/portal/issues/42/comments',
    ]);
    expect(JSON.parse(String(calls[1].body)).body).toContain('left open for your workflow');
    expect(createdActivities().map((data) => data.action)).toEqual(['ticket.synced', 'ticket.commented']);
    expect(summary).toMatchObject({ commentsPosted: 1, autoClosed: 0, failed: 0 });
  });

  it('does not fight a manual reopen after it auto-closed the ticket for the same closure', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding()]);
    mockDb.findingActivity.findMany.mockResolvedValueOnce(autoClosedHistory());
    const { fetchImpl, calls } = fakeFetch(() => ({ body: { state: 'open' } }));

    const summary = await syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW });

    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      'GET https://api.github.com/repos/acme/portal/issues/42',
    ]);
    expect(createdActivities().map((data) => data.action)).toEqual(['ticket.synced']);
    expect(summary).toMatchObject({ stateSynced: 1, commentsPosted: 0, autoClosed: 0, failed: 0 });
  });

  it('records a closed ticket on an open finding without resolving the finding', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([
      makeFinding({ status: 'in_progress', retestStatus: 'not_requested', resolvedAt: null, retestedAt: null }),
    ]);
    const { fetchImpl, calls } = fakeFetch(() => ({ body: { state: 'closed' } }));

    const summary = await syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW });

    expect(calls).toHaveLength(1);
    expect(createdActivities()).toHaveLength(1);
    const synced = JSON.parse(String(createdActivities()[0].metadata));
    expect(synced).toMatchObject({ remote: { state: 'closed', closed: true } });
    expect(summary).toMatchObject({
      remoteClosed: 1,
      remoteClosedOpenFindings: 1,
      stateSynced: 1,
      commentsPosted: 0,
      autoClosed: 0,
    });
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });

  it('isolates per-finding failures, redacts tokens from error messages and continues', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([
      makeFinding({ id: 'f-fail', ticketUrl: 'https://github.com/acme/portal/issues/1', ticketKey: '#1' }),
      makeFinding({ id: 'f-ok', ticketUrl: 'https://github.com/acme/portal/issues/2', ticketKey: '#2' }),
    ]);
    const { fetchImpl } = fakeFetch((call) => {
      if (call.url.endsWith('/issues/1')) {
        return { ok: false, status: 401, body: { message: 'Bad credentials for ghp_sync_token' } };
      }
      if (call.method === 'GET') return { body: { state: 'open' } };
      if (call.method === 'POST') return { status: 201, body: { id: 1 } };
      return { body: { state: 'closed' } };
    });

    const summary = await syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW });

    expect(summary).toMatchObject({ linkedFindings: 2, failed: 1, commentsPosted: 1, autoClosed: 1 });
    expect(summary.errors).toEqual([
      {
        findingId: 'f-fail',
        provider: 'github',
        ticketKey: '#1',
        message: 'GitHub rejected the ticket lookup (HTTP 401): Bad credentials for [REDACTED]',
      },
    ]);
    expect(JSON.stringify(summary)).not.toContain(GITHUB_ENV.GITHUB_TICKET_TOKEN);
    expect(summary.byTenant['tenant-1']).toMatchObject({ linkedFindings: 2, failed: 1, autoClosed: 1 });
  });

  it('infers the provider for legacy links and respects the configured repository', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([
      makeFinding({ ticketProvider: null, status: 'in_progress', resolvedAt: null, retestedAt: null }),
      makeFinding({
        id: 'f-other-repo',
        ticketProvider: 'github',
        ticketUrl: 'https://github.com/other/repo/issues/9',
        ticketKey: '#9',
        status: 'in_progress',
        resolvedAt: null,
        retestedAt: null,
      }),
    ]);
    const { fetchImpl, calls } = fakeFetch(() => ({ body: { state: 'closed' } }));

    const summary = await syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW });

    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe('https://api.github.com/repos/acme/portal/issues/42');
    expect(summary).toMatchObject({ linkedFindings: 1, skippedWrongTarget: 1, stateSynced: 1 });
  });
});

/* ── Jira sync ─────────────────────────────────────────────────────────── */

describe('syncTickets — Jira', () => {
  function jiraFinding(overrides: Partial<TicketSyncFinding> = {}): TicketSyncFinding {
    return makeFinding({
      ticketProvider: 'jira',
      ticketKey: 'SEC-12',
      ticketUrl: JIRA_TICKET_URL,
      ...overrides,
    });
  }

  it('polls the status, comments and transitions the issue to a done status', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([jiraFinding()]);
    const { fetchImpl, calls } = fakeFetch((call) => {
      if (call.method === 'GET' && call.url.endsWith('?fields=status')) {
        return { body: { fields: { status: { name: 'In Progress', statusCategory: { key: 'indeterminate' } } } } };
      }
      if (call.method === 'POST' && call.url.endsWith('/comment')) {
        return { status: 201, body: { id: '10001' } };
      }
      if (call.method === 'GET') {
        return {
          body: {
            transitions: [
              { id: '21', name: 'Start', to: { statusCategory: { key: 'indeterminate' } } },
              { id: '31', name: 'Done', to: { statusCategory: { key: 'done' } } },
            ],
          },
        };
      }
      return { status: 204, body: '' };
    });

    const summary = await syncTickets({ env: JIRA_ENV, fetchImpl, now: NOW });

    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      'GET https://acme.atlassian.net/rest/api/2/issue/SEC-12?fields=status',
      'POST https://acme.atlassian.net/rest/api/2/issue/SEC-12/comment',
      'GET https://acme.atlassian.net/rest/api/2/issue/SEC-12/transitions',
      'POST https://acme.atlassian.net/rest/api/2/issue/SEC-12/transitions',
    ]);
    const expectedAuth = `Basic ${Buffer.from('appsec@acme.test:jira-sync-token').toString('base64')}`;
    expect(calls[0].headers?.Authorization).toBe(expectedAuth);
    expect(JSON.parse(String(calls[1].body)).body).toContain('SQL Injection');
    expect(JSON.parse(String(calls[3].body))).toEqual({ transition: { id: '31' } });

    expect(createdActivities().map((data) => data.action)).toEqual(['ticket.synced', 'ticket.commented', 'ticket.auto_closed']);
    expect(JSON.parse(String(createdActivities()[0].metadata))).toMatchObject({
      ticket: { provider: 'jira', key: 'SEC-12', url: JIRA_TICKET_URL },
      remote: { state: 'In Progress', closed: false },
    });
    expect(summary).toMatchObject({
      linkedFindings: 1,
      stateSynced: 1,
      commentsPosted: 1,
      autoClosed: 1,
      failed: 0,
    });
    expect(JSON.stringify(summary)).not.toContain(JIRA_ENV.JIRA_API_TOKEN);
    expect(JSON.stringify(mockDb.findingActivity.create.mock.calls)).not.toContain(JIRA_ENV.JIRA_API_TOKEN);
  });

  it('treats a done-category status as closed and does not auto-resolve the finding', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([
      jiraFinding({ status: 'open', retestStatus: 'not_requested', resolvedAt: null, retestedAt: null }),
    ]);
    const { fetchImpl, calls } = fakeFetch(() => ({
      body: { fields: { status: { name: 'Done', statusCategory: { key: 'done' } } } },
    }));

    const summary = await syncTickets({ env: JIRA_ENV, fetchImpl, now: NOW });

    expect(calls).toHaveLength(1);
    expect(summary).toMatchObject({ remoteClosed: 1, remoteClosedOpenFindings: 1, autoClosed: 0, failed: 0 });
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });

  it('reports a missing done transition as a per-finding failure after the comment', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([jiraFinding()]);
    const { fetchImpl, calls } = fakeFetch((call) => {
      if (call.method === 'GET' && call.url.endsWith('?fields=status')) {
        return { body: { fields: { status: { name: 'In Progress', statusCategory: { key: 'indeterminate' } } } } };
      }
      if (call.method === 'POST' && call.url.endsWith('/comment')) return { status: 201, body: { id: '10001' } };
      return { body: { transitions: [{ id: '21', to: { statusCategory: { key: 'indeterminate' } } }] } };
    });

    const summary = await syncTickets({ env: JIRA_ENV, fetchImpl, now: NOW });

    expect(calls).toHaveLength(3);
    expect(summary).toMatchObject({ commentsPosted: 1, autoClosed: 0, failed: 1 });
    expect(summary.errors[0].message).toBe('Jira has no transition to a done status for SEC-12.');
    expect(createdActivities().map((data) => data.action)).toEqual(['ticket.synced', 'ticket.commented']);
  });

  it('skips Jira links outside the configured base URL', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([
      jiraFinding({ ticketUrl: 'https://other.atlassian.net/browse/SEC-12' }),
    ]);
    const { fetchImpl, calls } = fakeFetch(() => ({ body: {} }));
    const summary = await syncTickets({ env: JIRA_ENV, fetchImpl, now: NOW });
    expect(calls).toHaveLength(0);
    expect(summary).toMatchObject({ linkedFindings: 0, skippedWrongTarget: 1 });
  });
});

/* ── Linear sync ───────────────────────────────────────────────────────── */

describe('syncTickets — Linear', () => {
  function linearFinding(overrides: Partial<TicketSyncFinding> = {}): TicketSyncFinding {
    return makeFinding({
      ticketProvider: 'linear',
      ticketKey: 'ENG-42',
      ticketUrl: LINEAR_TICKET_URL,
      ...overrides,
    });
  }

  const linearIssue = {
    id: 'issue-uuid',
    identifier: 'ENG-42',
    state: { name: 'In Progress', type: 'started' },
    team: {
      id: 'team-123',
      states: {
        nodes: [
          { id: 'state-todo', name: 'Todo', type: 'unstarted' },
          { id: 'state-done', name: 'Done', type: 'completed' },
        ],
      },
    },
  };

  function linearHandler(options: { issue?: unknown; commentSuccess?: boolean; updateSuccess?: boolean } = {}) {
    return (call: FetchCall): FetchHandlerResult => {
      const query = String(JSON.parse(String(call.body)).query);
      if (query.includes('IssueSync')) return { body: { data: { issue: options.issue ?? linearIssue } } };
      if (query.includes('CommentCreate')) {
        return {
          body: {
            data: {
              commentCreate: {
                success: options.commentSuccess ?? true,
                comment: { id: 'comment-uuid' },
              },
            },
          },
        };
      }
      return {
        body: {
          data: {
            issueUpdate: {
              success: options.updateSuccess ?? true,
              issue: { id: 'issue-uuid', state: { name: 'Done', type: 'completed' } },
            },
          },
        },
      };
    };
  }

  it('polls the issue, posts a comment and moves it to the completed state', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([linearFinding()]);
    const { fetchImpl, calls } = fakeFetch(linearHandler());

    const summary = await syncTickets({ env: LINEAR_ENV, fetchImpl, now: NOW });

    expect(calls).toHaveLength(3);
    expect(calls.every((call) => call.url === 'https://api.linear.app/graphql')).toBe(true);
    expect(calls[0].headers?.Authorization).toBe('lin_sync_key');
    const firstBody = JSON.parse(String(calls[0].body));
    expect(firstBody.variables).toEqual({ id: 'ENG-42' });
    const commentBody = JSON.parse(String(calls[1].body));
    expect(commentBody.variables.input).toMatchObject({ issueId: 'issue-uuid' });
    expect(commentBody.variables.input.body).toContain('SQL Injection');
    const updateBody = JSON.parse(String(calls[2].body));
    expect(updateBody.variables).toEqual({ id: 'issue-uuid', input: { stateId: 'state-done' } });

    expect(createdActivities().map((data) => data.action)).toEqual(['ticket.synced', 'ticket.commented', 'ticket.auto_closed']);
    expect(JSON.parse(String(createdActivities()[2].metadata))).toMatchObject({
      ticket: { provider: 'linear', key: 'ENG-42', url: LINEAR_TICKET_URL },
      remote: { state: 'Done', closed: true },
    });
    expect(summary).toMatchObject({ stateSynced: 1, commentsPosted: 1, autoClosed: 1, failed: 0 });
    expect(JSON.stringify(summary)).not.toContain(LINEAR_ENV.LINEAR_API_KEY);
  });

  it('treats completed and canceled states as closed for an open finding', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([
      linearFinding({ status: 'open', retestStatus: 'not_requested', resolvedAt: null, retestedAt: null }),
    ]);
    const { fetchImpl, calls } = fakeFetch(linearHandler({
      issue: { ...linearIssue, state: { name: 'Canceled', type: 'canceled' } },
    }));

    const summary = await syncTickets({ env: LINEAR_ENV, fetchImpl, now: NOW });

    expect(calls).toHaveLength(1);
    expect(summary).toMatchObject({ remoteClosed: 1, remoteClosedOpenFindings: 1, autoClosed: 0, failed: 0 });
  });

  it('reports GraphQL errors and a missing completed state as failures', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([linearFinding()]);
    const graphqlError = fakeFetch(() => ({ body: { errors: [{ message: 'Issue not found' }] } }));
    const first = await syncTickets({ env: LINEAR_ENV, fetchImpl: graphqlError.fetchImpl, now: NOW });
    expect(first).toMatchObject({ failed: 1, stateSynced: 0 });
    expect(first.errors[0].message).toBe('Linear rejected the ticket lookup: Issue not found');

    mockDb.finding.findMany.mockResolvedValueOnce([linearFinding()]);
    mockDb.findingActivity.findMany.mockResolvedValueOnce([]);
    const noCompleted = fakeFetch(linearHandler({
      issue: {
        ...linearIssue,
        team: { id: 'team-123', states: { nodes: [{ id: 'state-todo', name: 'Todo', type: 'unstarted' }] } },
      },
    }));
    const second = await syncTickets({ env: LINEAR_ENV, fetchImpl: noCompleted.fetchImpl, now: NOW });
    expect(second).toMatchObject({ failed: 1, commentsPosted: 1, autoClosed: 0 });
    expect(second.errors[0].message).toBe('Linear team has no completed workflow state to close the ticket with.');
  });

  it('skips Linear issues that belong to a different team than LINEAR_TEAM_ID', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([linearFinding()]);
    const { fetchImpl, calls } = fakeFetch(linearHandler({
      issue: { ...linearIssue, team: { ...linearIssue.team, id: 'team-other' } },
    }));
    const summary = await syncTickets({ env: LINEAR_ENV, fetchImpl, now: NOW });
    expect(calls).toHaveLength(1);
    expect(summary).toMatchObject({
      linkedFindings: 0,
      skippedWrongTarget: 1,
      stateSynced: 0,
      commentsPosted: 0,
      autoClosed: 0,
      failed: 0,
    });
    expect(summary.byTenant).toEqual({});
    expect(mockDb.findingActivity.create).not.toHaveBeenCalled();
    expect(mockDb.auditLog.create).not.toHaveBeenCalled();
  });
});

/* ── Provider selection, config and locking ────────────────────────────── */

describe('syncTickets — provider selection and safety rails', () => {
  it('skips everything without querying when no provider is configured', async () => {
    const summary = await syncTickets({ env: {}, now: NOW });
    expect(summary).toMatchObject({ skipped: 'no-configured-provider', linkedFindings: 0, failed: 0 });
    expect(summary.providers.configured).toEqual([]);
    expect(summary.providers.unconfigured).toEqual(['github', 'jira', 'linear']);
    expect(mockDb.finding.findMany).not.toHaveBeenCalled();
    expect(mockDb.auditLog.create).not.toHaveBeenCalled();
  });

  it('rejects an explicitly requested provider that is not configured', async () => {
    await expect(syncTickets({ env: GITHUB_ENV, provider: 'jira', now: NOW }))
      .rejects.toMatchObject({ name: 'TicketProviderConfigError', statusCode: 503 });
    await expect(syncTickets({ env: GITHUB_ENV, provider: 'jira', now: NOW }))
      .rejects.toThrow(/JIRA_API_TOKEN/);
    expect(mockDb.finding.findMany).not.toHaveBeenCalled();
  });

  it('classifies unsupported, unconfigured and filtered-out providers', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([
      makeFinding({ id: 'f-other', ticketProvider: 'other', ticketUrl: 'https://jira.internal/browse/SEC-1', ticketKey: 'SEC-1' }),
      makeFinding({ id: 'f-jira', ticketProvider: 'jira', ticketUrl: JIRA_TICKET_URL, ticketKey: 'SEC-12' }),
      makeFinding({ id: 'f-github' }),
    ]);
    const { fetchImpl, calls } = fakeFetch(() => ({ body: { state: 'closed' } }));

    const summary = await syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW });

    expect(calls).toHaveLength(1);
    expect(summary).toMatchObject({
      findingsScanned: 3,
      linkedFindings: 1,
      skippedUnsupportedProvider: 1,
      skippedUnconfiguredProvider: 1,
      skippedWrongTarget: 0,
    });

    // A requested provider limits the run to that provider even when several are configured.
    mockDb.finding.findMany.mockResolvedValueOnce([
      makeFinding({ id: 'f-jira', ticketProvider: 'jira', ticketUrl: JIRA_TICKET_URL, ticketKey: 'SEC-12' }),
      makeFinding({ id: 'f-github' }),
    ]);
    const second = await syncTickets({
      env: { ...GITHUB_ENV, ...JIRA_ENV },
      provider: 'github',
      fetchImpl,
      now: NOW,
    });
    expect(second).toMatchObject({ linkedFindings: 1, skippedUnconfiguredProvider: 1 });
  });

  it('reports no linked tickets and audits an explicit tenant', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([]);
    const summary = await syncTickets({ env: GITHUB_ENV, tenantId: 'tenant-3', now: NOW });
    expect(summary).toMatchObject({ skipped: 'no-linked-tickets', findingsScanned: 0, linkedFindings: 0 });
    expect(mockDb.finding.findMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { tenantId: 'tenant-3', ticketUrl: { not: null } },
    }));
    expect(createdAudits()).toHaveLength(1);
    expect(createdAudits()[0]).toMatchObject({ tenantId: 'tenant-3', action: 'finding.ticket_sync' });
  });

  it('rejects an overlapping sync in the same process with HTTP 409', async () => {
    mockDb.finding.findMany.mockResolvedValue([makeFinding({ status: 'in_progress', resolvedAt: null, retestedAt: null })]);
    const { fetchImpl } = fakeFetch(() => ({ body: { state: 'closed' } }));
    const first = syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW });
    await expect(syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW }))
      .rejects.toMatchObject({ name: 'TicketSyncBusyError', statusCode: 409 });
    await expect(syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW }))
      .rejects.toBeInstanceOf(TicketSyncBusyError);
    await expect(first).resolves.toMatchObject({ linkedFindings: 1 });
    await expect(syncTickets({ env: GITHUB_ENV, fetchImpl, now: NOW })).resolves.toMatchObject({ linkedFindings: 1 });
  });
});

/* ── Scheduler ─────────────────────────────────────────────────────────── */

describe('ticket sync scheduler', () => {
  afterEach(() => {
    jest.useRealTimers();
  });

  it('is disabled unless TICKET_SYNC_ENABLED=true and parses its interval', () => {
    expect(resolveTicketSyncSchedulerConfig({})).toBeNull();
    expect(resolveTicketSyncSchedulerConfig({ TICKET_SYNC_ENABLED: 'false' })).toBeNull();
    expect(resolveTicketSyncSchedulerConfig({ TICKET_SYNC_ENABLED: 'true' })).toEqual({
      intervalMinutes: 15,
      tenantId: null,
      autoClose: true,
      comment: true,
      runOnStart: true,
    });
    expect(resolveTicketSyncSchedulerConfig({
      TICKET_SYNC_ENABLED: 'true',
      TICKET_SYNC_INTERVAL_MINUTES: '1',
      TICKET_SYNC_TENANT: 'tenant-2',
      TICKET_SYNC_AUTO_CLOSE: 'false',
      TICKET_SYNC_COMMENT: 'false',
      TICKET_SYNC_ON_START: 'false',
    })).toEqual({ intervalMinutes: 5, tenantId: 'tenant-2', autoClose: false, comment: false, runOnStart: false });
    expect(startTicketSyncScheduler({ env: {} })).toBeNull();
  });

  it('runs on start, logs a summary and reschedules after completion', async () => {
    jest.useFakeTimers();
    const sync = jest.fn().mockResolvedValue({
      stateSynced: 2,
      commentsPosted: 1,
      autoClosed: 1,
      failed: 0,
    });
    const logs: string[] = [];
    const handle = startTicketSyncScheduler({
      env: { TICKET_SYNC_ENABLED: 'true' },
      sync,
      intervalMs: 60_000,
      logger: (message) => logs.push(message),
    });
    expect(handle).not.toBeNull();
    await jest.advanceTimersByTimeAsync(0);
    expect(sync).toHaveBeenCalledTimes(1);
    expect(logs[0]).toContain('2 state update(s), 1 comment(s), 1 auto-close(s), 0 failure(s)');
    await jest.advanceTimersByTimeAsync(60_000);
    expect(sync).toHaveBeenCalledTimes(2);
    handle!.stop();
    await jest.advanceTimersByTimeAsync(180_000);
    expect(sync).toHaveBeenCalledTimes(2);
  });

  it('waits one interval when run-on-start is disabled and logs failures safely', async () => {
    jest.useFakeTimers();
    const sync = jest.fn().mockRejectedValueOnce(new Error('A ticket sync is already running.')).mockResolvedValue({});
    const logs: string[] = [];
    const handle = startTicketSyncScheduler({
      env: { TICKET_SYNC_ENABLED: 'true', TICKET_SYNC_ON_START: 'false' },
      sync,
      intervalMs: 60_000,
      logger: (message) => logs.push(message),
    });
    expect(sync).not.toHaveBeenCalled();
    await jest.advanceTimersByTimeAsync(60_000);
    expect(sync).toHaveBeenCalledTimes(1);
    expect(logs[0]).toContain('ticket sync failed');
    await jest.advanceTimersByTimeAsync(60_000);
    expect(sync).toHaveBeenCalledTimes(2);
    handle!.stop();
  });
});

describe('ticket sync summary shape', () => {
  it('contains the fields documented for the CLI and automation endpoint', () => {
    const summary: TicketSyncSummary = {
      syncedAt: NOW.toISOString(),
      tenantId: null,
      autoClose: true,
      comment: true,
      providers: { configured: [], unconfigured: [], missing: {}, configErrors: [] },
      findingsScanned: 0,
      linkedFindings: 0,
      skippedUnsupportedProvider: 0,
      skippedUnconfiguredProvider: 0,
      skippedWrongTarget: 0,
      remoteOpen: 0,
      remoteClosed: 0,
      remoteClosedOpenFindings: 0,
      stateSynced: 0,
      commentsPosted: 0,
      autoClosed: 0,
      failed: 0,
      errors: [],
      byTenant: {},
    };
    expect(TicketProviderConfigError).toBeDefined();
    expect(summary.autoClose).toBe(true);
  });
});
