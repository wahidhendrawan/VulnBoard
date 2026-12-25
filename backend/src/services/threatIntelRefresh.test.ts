import { gzipSync } from 'zlib';
import { mockDb } from '../../test/setup';
import { resetJobLocks } from './jobLock';
import type { ThreatIntelFinding } from './threatIntelApply';
import {
  DEFAULT_EPSS_FEED_URL,
  DEFAULT_KEV_FEED_URL,
  refreshThreatIntel,
  resolveThreatIntelRefreshConfig,
  resolveThreatRefreshSchedulerConfig,
  startThreatIntelRefreshScheduler,
  ThreatIntelRefreshError,
  type FeedFetchLike,
  type ThreatIntelRefreshSummary,
} from './threatIntelRefresh';

const NOW = new Date('2026-12-25T00:00:00.000Z');
const EPSS_URL = 'https://feeds.example.test/epss_scores-current.csv.gz';
const KEV_URL = 'https://feeds.example.test/known_exploited_vulnerabilities.json';
const FEED_ENV = {
  THREAT_INTEL_EPSS_URL: EPSS_URL,
  THREAT_INTEL_KEV_URL: KEV_URL,
};
const EPSS_CSV = [
  '#model_version:v2026.06.15,score_date:2026-12-24T12:00:00Z',
  'cve,epss,percentile',
  'CVE-2026-1111,0.42,0.91',
  'CVE-2026-2222,0.1,0.5',
  '',
].join('\n');
const EPSS_GZ = gzipSync(Buffer.from(EPSS_CSV, 'utf8'));
const KEV_JSON = JSON.stringify({
  vulnerabilities: [
    { cveID: 'CVE-2026-1111', dueDate: '2026-12-30', knownRansomwareCampaignUse: 'Known' },
  ],
});

type FeedResult = Awaited<ReturnType<FeedFetchLike>>;

function feedResponse(body: Buffer | string, status = 200): FeedResult {
  const buffer = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
  const copy = buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength) as ArrayBuffer;
  return { ok: status >= 200 && status < 300, status, arrayBuffer: async () => copy };
}

function fakeFeeds(overrides: { epss?: () => Promise<FeedResult>; kev?: () => Promise<FeedResult> } = {}) {
  const calls: Array<{ url: string; init: { headers?: Record<string, string>; signal?: AbortSignal } | undefined }> = [];
  const fetchImpl: FeedFetchLike = async (url, init) => {
    calls.push({ url, init });
    if (url.includes('epss')) return overrides.epss ? overrides.epss() : feedResponse(EPSS_GZ);
    return overrides.kev ? overrides.kev() : feedResponse(KEV_JSON);
  };
  return { fetchImpl, calls };
}

function makeFinding(overrides: Partial<ThreatIntelFinding> = {}): ThreatIntelFinding {
  return {
    id: 'finding-1',
    tenantId: 'tenant-1',
    severity: 'High',
    status: 'open',
    retestStatus: 'not_requested',
    owner: null,
    cve: null,
    dueDate: null,
    createdAt: new Date('2026-12-20T00:00:00.000Z'),
    updatedAt: new Date('2026-12-21T00:00:00.000Z'),
    resolvedAt: null,
    retestedAt: null,
    cvssVersion: null,
    cvssScore: null,
    cvssVector: null,
    epssScore: null,
    epssPercentile: null,
    epssUpdatedAt: null,
    kevListed: false,
    kevDueDate: null,
    kevRansomware: false,
    ticketProvider: null,
    ticketKey: null,
    ticketUrl: null,
    remediationNote: null,
    ...overrides,
  };
}

beforeEach(() => {
  resetJobLocks();
  mockDb.finding.findMany.mockReset();
  mockDb.finding.update.mockReset();
  mockDb.findingActivity.create.mockReset();
  mockDb.auditLog.create.mockReset();
  mockDb.auditLog.create.mockResolvedValue({});
  mockDb.$transaction.mockImplementation(async (callback: (tx: typeof mockDb) => unknown) => callback(mockDb));
});

describe('threat-intel refresh configuration', () => {
  it('uses the public feed defaults and clamps optional overrides', () => {
    expect(resolveThreatIntelRefreshConfig({})).toMatchObject({
      epssUrl: DEFAULT_EPSS_FEED_URL,
      kevUrl: DEFAULT_KEV_FEED_URL,
      allowHttp: false,
      tenantId: null,
      clearStaleKev: true,
    });
    const overridden = resolveThreatIntelRefreshConfig({
      THREAT_INTEL_EPSS_URL: 'https://mirror.example.test/epss.csv.gz',
      THREAT_INTEL_KEV_URL: 'https://mirror.example.test/kev.json',
      THREAT_INTEL_ALLOW_HTTP: 'true',
      THREAT_INTEL_REFRESH_TENANT: ' tenant-9 ',
      THREAT_INTEL_CLEAR_STALE_KEV: 'false',
      THREAT_INTEL_FEED_TIMEOUT_MS: '5',
    });
    expect(overridden.epssUrl).toBe('https://mirror.example.test/epss.csv.gz');
    expect(overridden.kevUrl).toBe('https://mirror.example.test/kev.json');
    expect(overridden.allowHttp).toBe(true);
    expect(overridden.tenantId).toBe('tenant-9');
    expect(overridden.clearStaleKev).toBe(false);
    expect(overridden.timeoutMs).toBe(1_000);
  });

  it('enables the scheduler only with THREAT_INTEL_REFRESH_ENABLED=true', () => {
    expect(resolveThreatRefreshSchedulerConfig({})).toBeNull();
    expect(resolveThreatRefreshSchedulerConfig({ THREAT_INTEL_REFRESH_ENABLED: 'false' })).toBeNull();
    expect(resolveThreatRefreshSchedulerConfig({ THREAT_INTEL_REFRESH_ENABLED: 'true' })).toMatchObject({
      intervalMinutes: 1440,
      tenantId: null,
      runOnStart: true,
    });
    expect(resolveThreatRefreshSchedulerConfig({
      THREAT_INTEL_REFRESH_ENABLED: 'true',
      THREAT_INTEL_REFRESH_INTERVAL_MINUTES: '5',
      THREAT_INTEL_REFRESH_TENANT: 'tenant-1',
      THREAT_INTEL_REFRESH_ON_START: 'false',
    })).toEqual({ intervalMinutes: 15, tenantId: 'tenant-1', runOnStart: false });
    expect(resolveThreatRefreshSchedulerConfig({
      THREAT_INTEL_REFRESH_ENABLED: 'true',
      THREAT_INTEL_REFRESH_INTERVAL_MINUTES: '99999',
    })?.intervalMinutes).toBe(10080);
    expect(resolveThreatRefreshSchedulerConfig({
      THREAT_INTEL_REFRESH_ENABLED: 'true',
      THREAT_INTEL_REFRESH_INTERVAL_MINUTES: 'not-a-number',
    })?.intervalMinutes).toBe(1440);
  });
});

describe('refreshThreatIntel', () => {
  it('downloads gzip EPSS and KEV feeds, updates matches, clears stale KEV flags and audits each tenant', async () => {
    const match = makeFinding({ id: 'f-match', tenantId: 'tenant-1', cve: 'CVE-2026-1111' });
    const unchanged = makeFinding({
      id: 'f-unchanged',
      tenantId: 'tenant-1',
      cve: 'CVE-2026-1111',
      epssScore: 0.42,
      epssPercentile: 0.91,
      epssUpdatedAt: new Date('2026-12-24T12:00:00.000Z'),
      kevListed: true,
      kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
      kevRansomware: true,
    });
    const stale = makeFinding({
      id: 'f-stale',
      tenantId: 'tenant-2',
      cve: 'CVE-2026-9999',
      kevListed: true,
      kevDueDate: new Date('2026-12-01T00:00:00.000Z'),
      kevRansomware: true,
    });
    // CVE-2026-2222 is still in EPSS but not in the KEV catalog: EPSS must
    // update while the stale KEV flag is cleared in the same finding.
    const epssOnlyStale = makeFinding({
      id: 'f-epss-only-stale',
      tenantId: 'tenant-1',
      cve: 'CVE-2026-2222',
      kevListed: true,
      kevDueDate: new Date('2026-12-01T00:00:00.000Z'),
      kevRansomware: true,
    });
    mockDb.finding.findMany.mockResolvedValueOnce([match, unchanged, stale, epssOnlyStale]);
    const { fetchImpl, calls } = fakeFeeds();

    const summary = await refreshThreatIntel({
      env: FEED_ENV,
      fetchImpl,
      now: NOW,
      audit: { actorSub: 'automation:threat-intel-refresh', trigger: 'test' },
    });

    expect(calls.map((call) => call.url)).toEqual([EPSS_URL, KEV_URL]);
    expect(calls[0].init?.headers).toMatchObject({ 'User-Agent': expect.stringMatching(/^VulnBoard\//) });
    expect(calls[0].init?.headers).not.toHaveProperty('Authorization');
    expect(calls[0].init?.signal).toBeDefined();
    expect(mockDb.finding.findMany).toHaveBeenCalledWith({ where: { cve: { not: null } } });

    expect(mockDb.finding.update).toHaveBeenCalledTimes(3);
    expect(mockDb.finding.update).toHaveBeenCalledWith({
      where: { id: 'f-match' },
      data: expect.objectContaining({
        epssScore: 0.42,
        epssPercentile: 0.91,
        epssUpdatedAt: new Date('2026-12-24T12:00:00.000Z'),
        kevListed: true,
        kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
        kevRansomware: true,
      }),
    });
    expect(mockDb.finding.update).toHaveBeenCalledWith({
      where: { id: 'f-stale' },
      data: expect.objectContaining({ kevListed: false, kevDueDate: null, kevRansomware: false }),
    });
    expect(mockDb.finding.update).toHaveBeenCalledWith({
      where: { id: 'f-epss-only-stale' },
      data: expect.objectContaining({
        epssScore: 0.1,
        epssPercentile: 0.5,
        kevListed: false,
        kevDueDate: null,
        kevRansomware: false,
      }),
    });

    expect(mockDb.findingActivity.create).toHaveBeenCalledTimes(3);
    const activities = mockDb.findingActivity.create.mock.calls.map((call: Array<{ data: Record<string, unknown> }>) => call[0].data);
    const staleActivity = activities.find((data: Record<string, unknown>) => data.findingId === 'f-stale');
    expect(staleActivity).toMatchObject({ action: 'risk.enriched', tenantId: 'tenant-2', actorId: null });
    expect(JSON.parse(String(staleActivity?.metadata))).toMatchObject({
      source: 'threat-intel-refresh',
      cve: 'CVE-2026-9999',
      stale: true,
      changes: { kevListed: { from: true, to: false } },
    });
    const matchActivity = activities.find((data: Record<string, unknown>) => data.findingId === 'f-match');
    expect(JSON.parse(String(matchActivity?.metadata))).toMatchObject({
      source: 'threat-intel-refresh',
      cve: 'CVE-2026-1111',
    });
    const epssOnlyStaleActivity = activities.find((data: Record<string, unknown>) => data.findingId === 'f-epss-only-stale');
    expect(JSON.parse(String(epssOnlyStaleActivity?.metadata))).toMatchObject({
      source: 'threat-intel-refresh',
      cve: 'CVE-2026-2222',
      stale: true,
      changes: {
        epssScore: { from: null, to: 0.1 },
        kevListed: { from: true, to: false },
      },
    });
    expect(JSON.stringify(activities)).not.toContain('feeds.example.test');

    expect(summary).toMatchObject({
      refreshedAt: NOW.toISOString(),
      tenantId: null,
      dryRun: false,
      feedEntries: { epss: 2, kev: 1 },
      relevantEntries: { epss: 2, kev: 1 },
      findingsInScope: 4,
      findingsMatched: 3,
      findingsUpdated: 3,
      epssUpdated: 2,
      kevUpdated: 3,
      kevCleared: 2,
      unchanged: 1,
    });
    expect(summary.byTenant).toEqual({
      'tenant-1': { findingsMatched: 3, findingsUpdated: 2, epssUpdated: 2, kevUpdated: 2, kevCleared: 1, unchanged: 1 },
      'tenant-2': { findingsMatched: 0, findingsUpdated: 1, epssUpdated: 0, kevUpdated: 1, kevCleared: 1, unchanged: 0 },
    });
    expect(JSON.stringify(summary)).not.toContain('feeds.example.test');

    expect(mockDb.auditLog.create).toHaveBeenCalledTimes(2);
    const audits = mockDb.auditLog.create.mock.calls.map((call: Array<{ data: Record<string, unknown> }>) => call[0].data);
    expect(audits.map((data: Record<string, unknown>) => data.tenantId).sort()).toEqual(['tenant-1', 'tenant-2']);
    for (const audit of audits) {
      expect(audit).toMatchObject({ action: 'finding.enrich_refresh', status: 'succeeded', actorSub: 'automation:threat-intel-refresh' });
      expect(JSON.parse(String(audit.metadata))).toMatchObject({ trigger: 'test', findings_in_scope: 4 });
      expect(JSON.stringify(audit)).not.toContain('feeds.example.test');
    }
  });

  it('restricts the refresh to one tenant when requested', async () => {
    const finding = makeFinding({ id: 'f-1', tenantId: 'tenant-1', cve: 'CVE-2026-1111' });
    mockDb.finding.findMany.mockResolvedValueOnce([finding]);
    const { fetchImpl } = fakeFeeds();

    const summary = await refreshThreatIntel({
      env: FEED_ENV,
      fetchImpl,
      now: NOW,
      tenantId: 'tenant-1',
    });

    expect(mockDb.finding.findMany).toHaveBeenCalledWith({ where: { cve: { not: null }, tenantId: 'tenant-1' } });
    expect(summary.tenantId).toBe('tenant-1');
    expect(summary.findingsUpdated).toBe(1);
    expect(Object.keys(summary.byTenant)).toEqual(['tenant-1']);
    expect(mockDb.auditLog.create).toHaveBeenCalledTimes(1);
    expect(mockDb.auditLog.create.mock.calls[0][0].data.tenantId).toBe('tenant-1');
  });

  it('skips the download when no finding has a CVE and audits an explicit tenant', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([]);
    const { fetchImpl, calls } = fakeFeeds();
    const skipAll = await refreshThreatIntel({ env: FEED_ENV, fetchImpl, now: NOW });
    expect(skipAll).toMatchObject({
      skipped: 'no-findings-with-cve',
      findingsInScope: 0,
      findingsUpdated: 0,
      feedEntries: { epss: 0, kev: 0 },
    });
    expect(calls).toHaveLength(0);
    expect(mockDb.auditLog.create).not.toHaveBeenCalled();

    mockDb.finding.findMany.mockResolvedValueOnce([]);
    const skipTenant = await refreshThreatIntel({ env: FEED_ENV, fetchImpl, now: NOW, tenantId: 'tenant-7' });
    expect(skipTenant.skipped).toBe('no-findings-with-cve');
    expect(mockDb.auditLog.create).toHaveBeenCalledWith({
      data: expect.objectContaining({ tenantId: 'tenant-7', action: 'finding.enrich_refresh' }),
    });
  });

  it('accepts a plain (uncompressed) EPSS feed and an http mirror only when explicitly allowed', async () => {
    mockDb.finding.findMany.mockResolvedValue([makeFinding({ cve: 'CVE-2026-1111' })]);
    const { fetchImpl, calls } = fakeFeeds({ epss: async () => feedResponse(EPSS_CSV) });
    const summary = await refreshThreatIntel({
      env: { THREAT_INTEL_EPSS_URL: 'http://mirror.internal/epss.csv', THREAT_INTEL_ALLOW_HTTP: 'true' },
      fetchImpl,
      epssUrl: 'http://mirror.internal/epss.csv',
      kevUrl: null,
      now: NOW,
    });
    expect(summary.feedEntries).toEqual({ epss: 2, kev: 0 });
    expect(summary.kevCleared).toBe(0);
    expect(calls.map((call) => call.url)).toEqual(['http://mirror.internal/epss.csv']);
  });

  it('aborts before writing when a feed fails, is malformed, unsafe or oversized', async () => {
    const finding = makeFinding({ cve: 'CVE-2026-1111' });
    mockDb.finding.findMany.mockResolvedValue([finding]);

    const httpError = fakeFeeds({ kev: async () => feedResponse('upstream down', 503) });
    await expect(refreshThreatIntel({ env: FEED_ENV, fetchImpl: httpError.fetchImpl, now: NOW }))
      .rejects.toMatchObject({ name: 'ThreatIntelRefreshError', statusCode: 502, message: 'The KEV feed request failed (HTTP 503).' });

    const malformed = fakeFeeds({ kev: async () => feedResponse('{"not":"a kev feed"') });
    await expect(refreshThreatIntel({ env: FEED_ENV, fetchImpl: malformed.fetchImpl, now: NOW }))
      .rejects.toThrow(/Threat-intel feed is invalid/);

    const insecure = fakeFeeds();
    await expect(refreshThreatIntel({
      env: { ...FEED_ENV, THREAT_INTEL_EPSS_URL: 'http://feeds.example.test/epss.csv' },
      fetchImpl: insecure.fetchImpl,
      now: NOW,
    })).rejects.toMatchObject({ statusCode: 500 });
    await expect(refreshThreatIntel({
      env: { ...FEED_ENV, THREAT_INTEL_EPSS_URL: 'http://feeds.example.test/epss.csv' },
      fetchImpl: insecure.fetchImpl,
      now: NOW,
    })).rejects.toThrow(/must use https/);
    expect(insecure.calls).toHaveLength(0);

    const embedded = fakeFeeds();
    await expect(refreshThreatIntel({
      env: { ...FEED_ENV, THREAT_INTEL_EPSS_URL: 'https://user:sup3rsecret@feeds.example.test/epss.csv' },
      fetchImpl: embedded.fetchImpl,
      now: NOW,
    })).rejects.toMatchObject({ statusCode: 500 });
    expect(embedded.calls).toHaveLength(0);

    const oversized = fakeFeeds({ epss: async () => feedResponse(Buffer.alloc(4096, 0x61)) });
    await expect(refreshThreatIntel({
      env: { ...FEED_ENV, THREAT_INTEL_MAX_FEED_BYTES: '1024' },
      fetchImpl: oversized.fetchImpl,
      now: NOW,
    })).rejects.toThrow(/download limit/);

    expect(mockDb.finding.update).not.toHaveBeenCalled();
    expect(mockDb.findingActivity.create).not.toHaveBeenCalled();
    expect(mockDb.auditLog.create).not.toHaveBeenCalled();
  });

  it('does not clear stale KEV flags when the KEV feed is empty or the option is disabled', async () => {
    const stale = makeFinding({
      id: 'f-stale',
      cve: 'CVE-2026-9999',
      kevListed: true,
      kevDueDate: new Date('2026-12-01T00:00:00.000Z'),
      kevRansomware: true,
    });
    mockDb.finding.findMany.mockResolvedValue([stale]);

    const emptyKev = fakeFeeds({ kev: async () => feedResponse(JSON.stringify({ vulnerabilities: [] })) });
    const emptySummary = await refreshThreatIntel({ env: FEED_ENV, fetchImpl: emptyKev.fetchImpl, now: NOW });
    expect(emptySummary).toMatchObject({
      feedEntries: { epss: 2, kev: 0 },
      findingsUpdated: 0,
      kevCleared: 0,
    });
    expect(mockDb.finding.update).not.toHaveBeenCalled();

    const schemaDrift = fakeFeeds({ kev: async () => feedResponse('{"schema":"unexpected"}') });
    await expect(refreshThreatIntel({ env: FEED_ENV, fetchImpl: schemaDrift.fetchImpl, now: NOW }))
      .rejects.toThrow(/must be an array or an object with a "vulnerabilities" array/);
    expect(mockDb.finding.update).not.toHaveBeenCalled();

    const normal = fakeFeeds();
    const disabled = await refreshThreatIntel({
      env: FEED_ENV,
      fetchImpl: normal.fetchImpl,
      now: NOW,
      clearStaleKev: false,
    });
    expect(disabled.findingsUpdated).toBe(0);
    expect(disabled.kevCleared).toBe(0);
    expect(mockDb.finding.update).not.toHaveBeenCalled();
  });

  it('supports a dry run that reports planned updates without writing', async () => {
    mockDb.finding.findMany.mockResolvedValueOnce([makeFinding({ cve: 'CVE-2026-1111' })]);
    const { fetchImpl } = fakeFeeds();
    const summary = await refreshThreatIntel({ env: FEED_ENV, fetchImpl, now: NOW, dryRun: true });
    expect(summary).toMatchObject({ dryRun: true, findingsMatched: 1, findingsUpdated: 1 });
    expect(mockDb.$transaction).not.toHaveBeenCalled();
    expect(mockDb.finding.update).not.toHaveBeenCalled();
    expect(mockDb.findingActivity.create).not.toHaveBeenCalled();
    expect(mockDb.auditLog.create).not.toHaveBeenCalled();
  });

  it('rejects an overlapping refresh in the same process with HTTP 409', async () => {
    mockDb.finding.findMany.mockResolvedValue([makeFinding({ cve: 'CVE-2026-1111' })]);
    const { fetchImpl } = fakeFeeds();
    const first = refreshThreatIntel({ env: FEED_ENV, fetchImpl, now: NOW });
    await expect(refreshThreatIntel({ env: FEED_ENV, fetchImpl, now: NOW }))
      .rejects.toMatchObject({ name: 'ThreatIntelRefreshError', statusCode: 409 });
    await expect(first).resolves.toMatchObject({ findingsUpdated: 1 });
    // The lock is released after the run completes.
    await expect(refreshThreatIntel({ env: FEED_ENV, fetchImpl, now: NOW })).resolves.toMatchObject({ findingsUpdated: 1 });
  });
});

describe('startThreatIntelRefreshScheduler', () => {
  afterEach(() => {
    jest.useRealTimers();
  });

  it('returns null unless THREAT_INTEL_REFRESH_ENABLED=true', () => {
    expect(startThreatIntelRefreshScheduler({ env: {} })).toBeNull();
  });

  it('runs immediately on start, logs the result and reschedules after completion', async () => {
    jest.useFakeTimers();
    const refresh = jest.fn().mockResolvedValue({ findingsUpdated: 3, kevCleared: 1 });
    const logs: string[] = [];
    const handle = startThreatIntelRefreshScheduler({
      env: { THREAT_INTEL_REFRESH_ENABLED: 'true' },
      refresh,
      intervalMs: 60_000,
      logger: (message) => logs.push(message),
    });
    expect(handle).not.toBeNull();
    await jest.advanceTimersByTimeAsync(0);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(logs[0]).toContain('3 finding(s) updated, 1 KEV flag(s) cleared');

    await jest.advanceTimersByTimeAsync(60_000);
    expect(refresh).toHaveBeenCalledTimes(2);
    handle!.stop();
    await jest.advanceTimersByTimeAsync(180_000);
    expect(refresh).toHaveBeenCalledTimes(2);
  });

  it('waits one interval before the first run when run-on-start is disabled', async () => {
    jest.useFakeTimers();
    const refresh = jest.fn().mockResolvedValue({ findingsUpdated: 0, kevCleared: 0 });
    const handle = startThreatIntelRefreshScheduler({
      env: { THREAT_INTEL_REFRESH_ENABLED: 'true', THREAT_INTEL_REFRESH_ON_START: 'false' },
      refresh,
      intervalMs: 60_000,
      logger: () => undefined,
    });
    expect(refresh).not.toHaveBeenCalled();
    await jest.advanceTimersByTimeAsync(59_999);
    expect(refresh).not.toHaveBeenCalled();
    await jest.advanceTimersByTimeAsync(1);
    expect(refresh).toHaveBeenCalledTimes(1);
    handle!.stop();
  });

  it('logs failures without leaking secrets and keeps the schedule alive', async () => {
    jest.useFakeTimers();
    const refresh = jest
      .fn()
      .mockRejectedValueOnce(new Error('The KEV feed request failed (HTTP 503).'))
      .mockResolvedValue({ findingsUpdated: 1, kevCleared: 0 });
    const logs: string[] = [];
    const handle = startThreatIntelRefreshScheduler({
      env: { THREAT_INTEL_REFRESH_ENABLED: 'true', THREAT_INTEL_EPSS_URL: 'https://feeds.example.test/epss.csv' },
      refresh,
      intervalMs: 60_000,
      logger: (message) => logs.push(message),
    });
    await jest.advanceTimersByTimeAsync(0);
    expect(logs[0]).toContain('threat-intel refresh failed');
    expect(logs[0]).not.toContain('feeds.example.test');
    await jest.advanceTimersByTimeAsync(60_000);
    expect(refresh).toHaveBeenCalledTimes(2);
    expect(logs[1]).toContain('1 finding(s) updated');
    handle!.stop();
  });
});

describe('refresh summary shape', () => {
  it('exposes the fields documented for the CLI and automation endpoint', () => {
    const summary: ThreatIntelRefreshSummary = {
      refreshedAt: NOW.toISOString(),
      tenantId: null,
      dryRun: false,
      feedEntries: { epss: 0, kev: 0 },
      relevantEntries: { epss: 0, kev: 0 },
      findingsInScope: 0,
      findingsMatched: 0,
      findingsUpdated: 0,
      epssUpdated: 0,
      kevUpdated: 0,
      kevCleared: 0,
      unchanged: 0,
      byTenant: {},
    };
    expect(ThreatIntelRefreshError).toBeDefined();
    expect(summary.dryRun).toBe(false);
  });
});
