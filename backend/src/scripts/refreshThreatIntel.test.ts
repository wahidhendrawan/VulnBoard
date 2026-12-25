import '../../test/setup';
import { parseRefreshArgs, runRefreshCli } from './refreshThreatIntel';
import type {
  ThreatIntelRefreshOptions,
  ThreatIntelRefreshSummary,
} from '../services/threatIntelRefresh';

function summary(overrides: Partial<ThreatIntelRefreshSummary> = {}): ThreatIntelRefreshSummary {
  return {
    refreshedAt: '2026-12-25T00:00:00.000Z',
    tenantId: null,
    dryRun: false,
    feedEntries: { epss: 10, kev: 2 },
    relevantEntries: { epss: 1, kev: 1 },
    findingsInScope: 3,
    findingsMatched: 2,
    findingsUpdated: 1,
    epssUpdated: 1,
    kevUpdated: 1,
    kevCleared: 0,
    unchanged: 1,
    byTenant: {},
    ...overrides,
  };
}

function capture() {
  const stdout: string[] = [];
  const stderr: string[] = [];
  return {
    stdout,
    stderr,
    deps: {
      stdout: (text: string) => stdout.push(text),
      stderr: (text: string) => stderr.push(text),
    },
  };
}

describe('refreshThreatIntel CLI arguments', () => {
  it('parses the documented flags', () => {
    expect(parseRefreshArgs([])).toEqual({ epssOnly: false, kevOnly: false, dryRun: false, help: false });
    expect(parseRefreshArgs([
      '--tenant', 'tenant-1',
      '--epss-url', 'https://mirror.example.test/epss.csv',
      '--kev-url', 'https://mirror.example.test/kev.json',
      '--no-clear-stale-kev',
      '--dry-run',
    ])).toEqual({
      tenantId: 'tenant-1',
      epssUrl: 'https://mirror.example.test/epss.csv',
      kevUrl: 'https://mirror.example.test/kev.json',
      epssOnly: false,
      kevOnly: false,
      clearStaleKev: false,
      dryRun: true,
      help: false,
    });
    expect(parseRefreshArgs(['--epss-only']).kevOnly).toBe(false);
    expect(parseRefreshArgs(['--kev-only']).kevOnly).toBe(true);
    expect(parseRefreshArgs(['-h']).help).toBe(true);
  });

  it('rejects unknown, incomplete and conflicting arguments', () => {
    expect(() => parseRefreshArgs(['--nope'])).toThrow(/Unknown argument/);
    expect(() => parseRefreshArgs(['--tenant'])).toThrow(/Missing value/);
    expect(() => parseRefreshArgs(['--epss-only', '--kev-only'])).toThrow(/not both/);
    expect(() => parseRefreshArgs(['--epss-only', '--epss-url', 'https://x.test/a'])).toThrow(/cannot be combined/);
    expect(() => parseRefreshArgs(['--kev-only', '--kev-url', 'https://x.test/a'])).toThrow(/cannot be combined/);
  });
});

describe('refreshThreatIntel CLI run', () => {
  it('prints the summary JSON and a short status line, then disconnects', async () => {
    const { deps, stdout, stderr } = capture();
    const refresh = jest.fn(async (_options: ThreatIntelRefreshOptions) => summary({
      findingsUpdated: 2,
      kevCleared: 1,
      dryRun: true,
    }));
    const disconnect = jest.fn(async () => undefined);

    const code = await runRefreshCli(['--tenant', 'tenant-1', '--dry-run'], { ...deps, refresh, disconnect });

    expect(code).toBe(0);
    expect(refresh).toHaveBeenCalledWith({
      tenantId: 'tenant-1',
      epssUrl: undefined,
      kevUrl: undefined,
      clearStaleKev: undefined,
      dryRun: true,
      audit: { trigger: 'cli' },
    });
    expect(JSON.parse(stdout[0])).toMatchObject({ findingsUpdated: 2, kevCleared: 1, dryRun: true });
    expect(stderr[0]).toContain('dry run: 2 finding(s) updated, 1 KEV flag(s) cleared, 1 unchanged.');
    expect(disconnect).toHaveBeenCalledTimes(1);
  });

  it('maps --epss-only, --kev-only and --no-clear-stale-kev onto the refresh options', async () => {
    const { deps } = capture();
    const refresh = jest.fn(async () => summary());
    const disconnect = jest.fn(async () => undefined);
    await runRefreshCli(['--epss-only', '--no-clear-stale-kev'], { ...deps, refresh, disconnect });
    expect(refresh).toHaveBeenLastCalledWith(expect.objectContaining({ epssUrl: undefined, kevUrl: null, clearStaleKev: false }));
    await runRefreshCli(['--kev-only'], { ...deps, refresh, disconnect });
    expect(refresh).toHaveBeenLastCalledWith(expect.objectContaining({ epssUrl: null, kevUrl: undefined }));
  });

  it('returns 1 and prints the sanitized error when the refresh fails', async () => {
    const { deps, stdout, stderr } = capture();
    const refresh = jest.fn(async () => {
      throw new Error('The KEV feed request failed (HTTP 503).');
    });
    const disconnect = jest.fn(async () => undefined);
    const code = await runRefreshCli([], { ...deps, refresh, disconnect });
    expect(code).toBe(1);
    expect(stdout).toHaveLength(0);
    expect(stderr[0]).toBe('Threat-intel refresh failed: The KEV feed request failed (HTTP 503).');
    expect(disconnect).toHaveBeenCalledTimes(1);
  });

  it('prints usage for --help and exits 1 on invalid arguments', async () => {
    const { deps, stdout, stderr } = capture();
    const refresh = jest.fn(async () => summary());
    expect(await runRefreshCli(['--help'], { ...deps, refresh })).toBe(0);
    expect(stdout[0]).toContain('Usage: refreshThreatIntel');
    expect(refresh).not.toHaveBeenCalled();

    const bad = capture();
    expect(await runRefreshCli(['--bogus'], { ...bad.deps, refresh })).toBe(1);
    expect(bad.stderr[0]).toContain('Unknown argument');
  });
});
