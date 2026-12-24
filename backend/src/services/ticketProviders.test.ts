import {
  buildTicketPayload,
  createTicket,
  readPublicUrl,
  resolveTicketProvider,
  ticketProviderMissing,
  ticketProviderStatus,
  TICKET_CREATION_PROVIDERS,
  TicketError,
  TicketProviderConfigError,
  TicketProviderRequestError,
  type FetchLike,
  type TicketFindingSource,
} from './ticketProviders';

const NOW = new Date('2026-12-24T12:00:00.000Z');

const GITHUB_ENV = {
  GITHUB_TICKET_TOKEN: 'ghp_test_token',
  GITHUB_TICKET_REPO: 'acme/portal',
};
const JIRA_ENV = {
  JIRA_BASE_URL: 'https://acme.atlassian.net/',
  JIRA_EMAIL: 'appsec@acme.test',
  JIRA_API_TOKEN: 'jira-api-token',
  JIRA_PROJECT_KEY: 'SEC',
};
const LINEAR_ENV = {
  LINEAR_API_KEY: 'lin_api_key',
  LINEAR_TEAM_ID: 'team-123',
};

function makeFinding(overrides: Partial<TicketFindingSource> = {}): TicketFindingSource {
  return {
    id: 'finding-1',
    title: 'SQL Injection',
    severity: 'High',
    status: 'in_progress',
    retestStatus: 'not_requested',
    owner: 'appsec@acme.test',
    cve: 'CVE-2026-12345',
    dueDate: new Date('2026-12-31T00:00:00.000Z'),
    createdAt: new Date('2026-12-20T00:00:00.000Z'),
    updatedAt: new Date('2026-12-22T00:00:00.000Z'),
    resolvedAt: null,
    retestedAt: null,
    cvssVersion: '4.0',
    cvssScore: 9.3,
    cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    epssScore: 0.42,
    epssPercentile: 0.91,
    epssUpdatedAt: new Date('2026-12-23T00:00:00.000Z'),
    kevListed: true,
    kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
    kevRansomware: true,
    ticketProvider: null,
    ticketKey: null,
    ticketUrl: null,
    description: 'The login endpoint concatenates user input into SQL.',
    impact: 'An attacker can read or modify any table.',
    recommendation: 'Use parameterized queries.',
    evidence: 'sqlmap confirmed boolean-based blind injection.',
    engagement: { id: 'eng-1', clientName: 'Acme', projectName: 'Portal' },
    ...overrides,
  };
}

type FetchCall = { url: string; init: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal } };

function fakeFetch(response: { ok?: boolean; status?: number; body?: unknown; error?: Error }) {
  const calls: FetchCall[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    calls.push({ url, init: init ?? {} });
    if (response.error) throw response.error;
    return {
      ok: response.ok ?? true,
      status: response.status ?? 200,
      text: async () => (typeof response.body === 'string' ? response.body : JSON.stringify(response.body ?? {})),
    };
  };
  return { fetchImpl, calls };
}

describe('ticket provider configuration', () => {
  it('reports missing variables for every provider when nothing is configured', () => {
    const status = ticketProviderStatus({});
    expect(status.map((entry) => entry.provider)).toEqual([...TICKET_CREATION_PROVIDERS]);
    expect(status.every((entry) => !entry.configured)).toBe(true);
    expect(status.find((entry) => entry.provider === 'github')?.missing).toEqual(['GITHUB_TICKET_TOKEN', 'GITHUB_TICKET_REPO']);
    expect(status.find((entry) => entry.provider === 'jira')?.missing).toEqual([
      'JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT_KEY',
    ]);
    expect(status.find((entry) => entry.provider === 'linear')?.missing).toEqual(['LINEAR_API_KEY', 'LINEAR_TEAM_ID']);
  });

  it('treats blank values as missing and fully populated providers as configured', () => {
    expect(ticketProviderMissing('github', { GITHUB_TICKET_TOKEN: '  ', GITHUB_TICKET_REPO: 'acme/portal' }))
      .toEqual(['GITHUB_TICKET_TOKEN']);
    const status = ticketProviderStatus({ ...LINEAR_ENV });
    expect(status.find((entry) => entry.provider === 'linear')).toEqual({ provider: 'linear', configured: true, missing: [] });
    expect(status.find((entry) => entry.provider === 'github')?.configured).toBe(false);
  });

  it('auto-selects the only configured provider, rejects ambiguity and missing credentials', () => {
    expect(resolveTicketProvider(undefined, GITHUB_ENV)).toBe('github');
    expect(() => resolveTicketProvider(undefined, { ...GITHUB_ENV, ...JIRA_ENV })).toThrow(/Multiple ticket providers/);
    try {
      resolveTicketProvider(undefined, { ...GITHUB_ENV, ...JIRA_ENV });
    } catch (error) {
      expect(error).toBeInstanceOf(TicketError);
      expect((error as TicketError).statusCode).toBe(400);
    }
    expect(() => resolveTicketProvider(undefined, {})).toThrow(TicketProviderConfigError);
    expect(() => resolveTicketProvider('jira', { ...JIRA_ENV, JIRA_API_TOKEN: '' })).toThrow(/JIRA_API_TOKEN/);
    expect(resolveTicketProvider('jira', JIRA_ENV)).toBe('jira');
  });

  it('reads an optional, validated public URL', () => {
    expect(readPublicUrl({})).toBeUndefined();
    expect(readPublicUrl({ VULNBOARD_PUBLIC_URL: 'https://vulnboard.acme.test/' })).toBe('https://vulnboard.acme.test');
    expect(readPublicUrl({ VULNBOARD_PUBLIC_URL: 'javascript:alert(1)' })).toBeUndefined();
    expect(readPublicUrl({ VULNBOARD_PUBLIC_URL: 'not a url' })).toBeUndefined();
  });
});

describe('buildTicketPayload', () => {
  it('renders remediation context, narrative sections and a backlink', () => {
    const payload = buildTicketPayload(makeFinding(), { publicUrl: 'https://vulnboard.acme.test', now: NOW });

    expect(payload.title).toBe('[High] SQL Injection');
    expect(payload.truncated).toBe(false);
    expect(payload.body).toContain('## Summary');
    expect(payload.body).toContain('## Remediation context');
    expect(payload.body).toContain('| Priority | P0 (score 100) |');
    expect(payload.body).toContain('| CVSS | 9.3 (v4.0) — `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |');
    expect(payload.body).toContain('| EPSS | 42.0%, percentile 91.0%, updated 2026-12-23 |');
    expect(payload.body).toContain('| CISA KEV | listed, known ransomware use, due 2026-12-30 |');
    expect(payload.body).toContain('| Owner | appsec@acme.test |');
    expect(payload.body).toContain('| Effective due date | 2026-12-30 (kev) |');
    expect(payload.body).toContain('| Engagement | Acme — Portal |');
    expect(payload.body).toContain('## Impact');
    expect(payload.body).toContain('## Recommendation');
    expect(payload.body).toContain('## Evidence');
    expect(payload.body).toContain('https://vulnboard.acme.test/remediation?finding=finding-1');
    expect(payload.body).not.toContain('ghp_test_token');
  });

  it('handles findings without enrichment, description, ticket backlink or narrative', () => {
    const payload = buildTicketPayload(makeFinding({
      severity: 'Low',
      status: 'resolved',
      retestStatus: 'passed',
      owner: null,
      cve: null,
      dueDate: null,
      cvssVersion: null,
      cvssScore: null,
      cvssVector: null,
      epssScore: null,
      epssPercentile: null,
      epssUpdatedAt: null,
      kevListed: false,
      kevDueDate: null,
      kevRansomware: false,
      description: null,
      impact: null,
      recommendation: null,
      evidence: null,
      engagement: null,
    }), { now: NOW });

    expect(payload.title).toBe('[Low] SQL Injection');
    expect(payload.body).toContain('No description was recorded for this finding.');
    expect(payload.body).toContain('| Priority | closed |');
    expect(payload.body).toContain('| Effective due date | 2027-03-20 (sla) |');
    expect(payload.body).not.toContain('| CVE |');
    expect(payload.body).not.toContain('| CVSS |');
    expect(payload.body).not.toContain('| EPSS |');
    expect(payload.body).not.toContain('| CISA KEV |');
    expect(payload.body).not.toContain('## Impact');
    expect(payload.body).not.toContain('open in VulnBoard');
  });

  it('escapes backslashes and pipes in Markdown table cells', () => {
    const payload = buildTicketPayload(makeFinding({ owner: 'team\\ops|platform' }), { now: NOW });
    expect(payload.body).toContain('| Owner | team\\\\ops\\|platform |');
  });

  it('caps the title and truncates oversized evidence bodies', () => {
    const payload = buildTicketPayload(makeFinding({
      title: `Very long ${'x'.repeat(400)}`,
      evidence: `E${'A'.repeat(30_000)}`,
    }), { now: NOW });

    expect(payload.title.length).toBeLessThanOrEqual(250);
    expect(payload.title.endsWith('…')).toBe(true);
    expect(payload.truncated).toBe(true);
    expect(payload.body.length).toBeLessThanOrEqual(12_000);
    expect(payload.body).toContain('Truncated by VulnBoard');
  });
});

describe('createTicket — GitHub', () => {
  it('creates an issue through the GitHub REST API and returns its key and URL', async () => {
    const { fetchImpl, calls } = fakeFetch({ status: 201, body: { number: 42, html_url: 'https://github.com/acme/portal/issues/42' } });

    const result = await createTicket('github', makeFinding(), { env: { ...GITHUB_ENV }, fetchImpl, now: NOW });

    expect(result).toMatchObject({
      provider: 'github',
      key: '#42',
      url: 'https://github.com/acme/portal/issues/42',
      title: '[High] SQL Injection',
      truncated: false,
    });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe('https://api.github.com/repos/acme/portal/issues');
    expect(calls[0].init.method).toBe('POST');
    expect(calls[0].init.headers).toMatchObject({
      Authorization: 'Bearer ghp_test_token',
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json',
      'X-GitHub-Api-Version': '2022-11-28',
    });
    expect(String(calls[0].init.headers?.['User-Agent'])).toMatch(/^VulnBoard\//);
    const body = JSON.parse(String(calls[0].init.body));
    expect(body.title).toBe('[High] SQL Injection');
    expect(body.body).toContain('## Remediation context');
    expect(calls[0].init.signal).toBeDefined();
  });

  it('reports provider errors without leaking the token', async () => {
    const { fetchImpl } = fakeFetch({ ok: false, status: 401, body: { message: 'Bad credentials' } });

    await expect(createTicket('github', makeFinding(), { env: { ...GITHUB_ENV }, fetchImpl, now: NOW }))
      .rejects.toMatchObject({ statusCode: 502, name: 'TicketProviderRequestError', provider: 'github' });
    await expect(createTicket('github', makeFinding(), { env: { ...GITHUB_ENV }, fetchImpl, now: NOW }))
      .rejects.toThrow(/GitHub rejected the issue creation \(HTTP 401\): Bad credentials/);
    await expect(createTicket('github', makeFinding(), { env: { ...GITHUB_ENV }, fetchImpl, now: NOW }))
      .rejects.not.toThrow(/ghp_test_token/);
  });

  it('rejects unexpected success payloads and network failures', async () => {
    const unexpected = fakeFetch({ status: 201, body: { message: 'not an issue' } });
    await expect(createTicket('github', makeFinding(), { env: { ...GITHUB_ENV }, fetchImpl: unexpected.fetchImpl, now: NOW }))
      .rejects.toThrow(/unexpected response/);

    const offline = fakeFetch({ error: new Error('getaddrinfo ENOTFOUND api.github.com') });
    await expect(createTicket('github', makeFinding(), { env: { ...GITHUB_ENV }, fetchImpl: offline.fetchImpl, now: NOW }))
      .rejects.toMatchObject({ statusCode: 502 });
    await expect(createTicket('github', makeFinding(), { env: { ...GITHUB_ENV }, fetchImpl: offline.fetchImpl, now: NOW }))
      .rejects.toThrow(/Could not reach github/);
  });

  it('refuses invalid repository configuration and missing credentials', async () => {
    const { fetchImpl } = fakeFetch({ body: {} });
    await expect(createTicket('github', makeFinding(), { env: { GITHUB_TICKET_TOKEN: 'x', GITHUB_TICKET_REPO: 'not-a-repo' }, fetchImpl, now: NOW }))
      .rejects.toThrow(/owner\/repo/);
    await expect(createTicket('github', makeFinding(), { env: {}, fetchImpl, now: NOW }))
      .rejects.toBeInstanceOf(TicketProviderConfigError);
  });
});

describe('createTicket — Jira', () => {
  it('creates an issue with basic auth and returns the browse URL', async () => {
    const { fetchImpl, calls } = fakeFetch({ status: 201, body: { id: '10001', key: 'SEC-12', self: 'https://acme.atlassian.net/rest/api/2/issue/10001' } });

    const result = await createTicket('jira', makeFinding(), { env: { ...JIRA_ENV }, fetchImpl, now: NOW });

    expect(result).toMatchObject({
      provider: 'jira',
      key: 'SEC-12',
      url: 'https://acme.atlassian.net/browse/SEC-12',
      title: '[High] SQL Injection',
    });
    expect(calls[0].url).toBe('https://acme.atlassian.net/rest/api/2/issue');
    expect(calls[0].init.headers?.Authorization)
      .toBe(`Basic ${Buffer.from('appsec@acme.test:jira-api-token').toString('base64')}`);
    const body = JSON.parse(String(calls[0].init.body));
    expect(body.fields.project).toEqual({ key: 'SEC' });
    expect(body.fields.issuetype).toEqual({ name: 'Task' });
    expect(body.fields.summary).toBe('[High] SQL Injection');
    expect(body.fields.description).toContain('## Remediation context');
  });

  it('honours JIRA_ISSUE_TYPE and rejects insecure or credential-bearing base URLs', async () => {
    const { fetchImpl, calls } = fakeFetch({ status: 201, body: { key: 'SEC-13' } });
    await createTicket('jira', makeFinding(), {
      env: { ...JIRA_ENV, JIRA_ISSUE_TYPE: 'Bug', JIRA_BASE_URL: 'https://jira.acme.test/jira' },
      fetchImpl,
      now: NOW,
    });
    expect(calls[0].url).toBe('https://jira.acme.test/jira/rest/api/2/issue');
    expect(JSON.parse(String(calls[0].init.body)).fields.issuetype).toEqual({ name: 'Bug' });

    await expect(createTicket('jira', makeFinding(), { env: { ...JIRA_ENV, JIRA_BASE_URL: 'http://jira.acme.test' }, fetchImpl, now: NOW }))
      .rejects.toThrow(/must use https/);
    await expect(createTicket('jira', makeFinding(), { env: { ...JIRA_ENV, JIRA_BASE_URL: 'http://jira.acme.test', JIRA_ALLOW_HTTP: 'true' }, fetchImpl, now: NOW }))
      .resolves.toMatchObject({ provider: 'jira' });
    await expect(createTicket('jira', makeFinding(), { env: { ...JIRA_ENV, JIRA_BASE_URL: 'https://user:pass@acme.atlassian.net' }, fetchImpl, now: NOW }))
      .rejects.toThrow(/must not embed credentials/);
  });

  it('surfaces Jira error messages and validates the response key', async () => {
    const denied = fakeFetch({ ok: false, status: 400, body: { errorMessages: ['project is required'], errors: {} } });
    await expect(createTicket('jira', makeFinding(), { env: { ...JIRA_ENV }, fetchImpl: denied.fetchImpl, now: NOW }))
      .rejects.toThrow(/Jira rejected the issue creation \(HTTP 400\): project is required/);

    const malformed = fakeFetch({ status: 201, body: { id: '10001' } });
    await expect(createTicket('jira', makeFinding(), { env: { ...JIRA_ENV }, fetchImpl: malformed.fetchImpl, now: NOW }))
      .rejects.toThrow(/unexpected response/);
  });
});

describe('createTicket — Linear', () => {
  it('creates an issue through the Linear GraphQL API', async () => {
    const { fetchImpl, calls } = fakeFetch({
      status: 200,
      body: { data: { issueCreate: { success: true, issue: { id: 'issue-uuid', identifier: 'ENG-42', url: 'https://linear.app/acme/issue/ENG-42' } } } },
    });

    const result = await createTicket('linear', makeFinding(), { env: { ...LINEAR_ENV }, fetchImpl, now: NOW });

    expect(result).toMatchObject({
      provider: 'linear',
      key: 'ENG-42',
      url: 'https://linear.app/acme/issue/ENG-42',
    });
    expect(calls[0].url).toBe('https://api.linear.app/graphql');
    expect(calls[0].init.headers?.Authorization).toBe('lin_api_key');
    const body = JSON.parse(String(calls[0].init.body));
    expect(body.query).toContain('issueCreate');
    expect(body.variables.input).toMatchObject({ teamId: 'team-123', title: '[High] SQL Injection' });
    expect(body.variables.input.description).toContain('## Summary');
  });

  it('handles GraphQL errors, rejected mutations and malformed responses', async () => {
    const graphqlErrors = fakeFetch({ status: 200, body: { errors: [{ message: 'Team not found' }] } });
    await expect(createTicket('linear', makeFinding(), { env: { ...LINEAR_ENV }, fetchImpl: graphqlErrors.fetchImpl, now: NOW }))
      .rejects.toThrow(/Linear rejected the issue creation: Team not found/);

    const rejected = fakeFetch({ status: 200, body: { data: { issueCreate: { success: false, issue: null } } } });
    await expect(createTicket('linear', makeFinding(), { env: { ...LINEAR_ENV }, fetchImpl: rejected.fetchImpl, now: NOW }))
      .rejects.toThrow(/unexpected response/);

    const httpError = fakeFetch({ ok: false, status: 401, body: { errors: [{ message: 'Invalid API key' }] } });
    await expect(createTicket('linear', makeFinding(), { env: { ...LINEAR_ENV }, fetchImpl: httpError.fetchImpl, now: NOW }))
      .rejects.toMatchObject({ statusCode: 502 });
  });

  it('requires both the API key and team id', async () => {
    const { fetchImpl } = fakeFetch({ body: {} });
    await expect(createTicket('linear', makeFinding(), { env: { LINEAR_API_KEY: 'lin' }, fetchImpl, now: NOW }))
      .rejects.toMatchObject({ statusCode: 503, missing: ['LINEAR_TEAM_ID'] });
  });
});

describe('createTicket — failure classification', () => {
  it('marks provider request failures with a provider and HTTP 502', async () => {
    const { fetchImpl } = fakeFetch({ ok: false, status: 500, body: 'upstream exploded' });
    const error = await createTicket('github', makeFinding(), { env: { ...GITHUB_ENV }, fetchImpl, now: NOW }).catch((caught) => caught);
    expect(error).toBeInstanceOf(TicketProviderRequestError);
    expect(error.provider).toBe('github');
    expect(error.statusCode).toBe(502);
    expect(error.message).toContain('upstream exploded');
  });
});
