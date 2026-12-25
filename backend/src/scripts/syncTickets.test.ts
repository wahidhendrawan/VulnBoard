import '../../test/setup';
import { parseSyncArgs, runSyncCli } from './syncTickets';
import type { TicketSyncOptions, TicketSyncSummary } from '../services/ticketSync';

function summary(overrides: Partial<TicketSyncSummary> = {}): TicketSyncSummary {
  return {
    syncedAt: '2026-12-25T00:00:00.000Z',
    tenantId: null,
    autoClose: true,
    comment: true,
    providers: { configured: ['github'], unconfigured: ['jira', 'linear'], missing: {}, configErrors: [] },
    findingsScanned: 2,
    linkedFindings: 2,
    skippedUnsupportedProvider: 0,
    skippedUnconfiguredProvider: 0,
    skippedWrongTarget: 0,
    remoteOpen: 2,
    remoteClosed: 0,
    remoteClosedOpenFindings: 0,
    stateSynced: 2,
    commentsPosted: 1,
    autoClosed: 1,
    failed: 0,
    errors: [],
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

describe('syncTickets CLI arguments', () => {
  it('parses the documented flags', () => {
    expect(parseSyncArgs([])).toEqual({ help: false });
    expect(parseSyncArgs([
      '--tenant', 'tenant-1',
      '--provider', 'JIRA',
      '--no-auto-close',
      '--no-comment',
    ])).toEqual({
      tenantId: 'tenant-1',
      provider: 'jira',
      autoClose: false,
      comment: false,
      help: false,
    });
    expect(parseSyncArgs(['-h']).help).toBe(true);
  });

  it('rejects unknown arguments, missing values and unsupported providers', () => {
    expect(() => parseSyncArgs(['--nope'])).toThrow(/Unknown argument/);
    expect(() => parseSyncArgs(['--tenant'])).toThrow(/Missing value/);
    expect(() => parseSyncArgs(['--provider', 'other'])).toThrow(/--provider must be one of/);
  });
});

describe('syncTickets CLI run', () => {
  it('prints the summary JSON and status line, then disconnects', async () => {
    const { deps, stdout, stderr } = capture();
    const sync = jest.fn(async (_options: TicketSyncOptions) => summary());
    const disconnect = jest.fn(async () => undefined);

    const code = await runSyncCli(['--tenant', 'tenant-1', '--provider', 'github', '--no-comment'], {
      ...deps,
      sync,
      disconnect,
    });

    expect(code).toBe(0);
    expect(sync).toHaveBeenCalledWith({
      tenantId: 'tenant-1',
      provider: 'github',
      autoClose: undefined,
      comment: false,
      audit: { trigger: 'cli' },
    });
    expect(JSON.parse(stdout[0])).toMatchObject({ linkedFindings: 2, autoClosed: 1 });
    expect(stderr[0]).toContain('2 linked ticket(s): 2 state update(s), 1 comment(s), 1 auto-close(s), 0 failure(s).');
    expect(disconnect).toHaveBeenCalledTimes(1);
  });

  it('returns 1 when any ticket failed, but still prints the summary', async () => {
    const { deps, stdout, stderr } = capture();
    const sync = jest.fn(async () => summary({
      failed: 1,
      errors: [{ findingId: 'f-1', provider: 'github', ticketKey: '#1', message: 'provider failed' }],
    }));
    const disconnect = jest.fn(async () => undefined);
    const code = await runSyncCli([], { ...deps, sync, disconnect });
    expect(code).toBe(1);
    expect(JSON.parse(stdout[0]).errors).toHaveLength(1);
    expect(stderr[0]).toContain('1 failure(s)');
  });

  it('exits 0 with a notice when no provider is configured', async () => {
    const { deps, stdout, stderr } = capture();
    const sync = jest.fn(async () => summary({ skipped: 'no-configured-provider', linkedFindings: 0 }));
    const disconnect = jest.fn(async () => undefined);
    const code = await runSyncCli([], { ...deps, sync, disconnect });
    expect(code).toBe(0);
    expect(JSON.parse(stdout[0]).skipped).toBe('no-configured-provider');
    expect(stderr[0]).toContain('No ticket provider is configured');
  });

  it('redacts provider secrets from fatal errors', async () => {
    const previous = process.env.GITHUB_TICKET_TOKEN;
    process.env.GITHUB_TICKET_TOKEN = 'ghp_sync_token';
    try {
      const { deps, stderr } = capture();
      const sync = jest.fn(async () => {
        throw new Error('GitHub exploded while using ghp_sync_token');
      });
      const disconnect = jest.fn(async () => undefined);
      const code = await runSyncCli([], { ...deps, sync, disconnect });
      expect(code).toBe(1);
      expect(stderr[0]).toBe('Ticket sync failed: GitHub exploded while using [REDACTED]');
      expect(stderr[0]).not.toContain('ghp_sync_token');
    } finally {
      if (previous === undefined) delete process.env.GITHUB_TICKET_TOKEN;
      else process.env.GITHUB_TICKET_TOKEN = previous;
    }
  });

  it('prints usage for --help and exits 1 on invalid arguments', async () => {
    const { deps, stdout, stderr } = capture();
    const sync = jest.fn(async () => summary());
    expect(await runSyncCli(['--help'], { ...deps, sync })).toBe(0);
    expect(stdout[0]).toContain('Usage: syncTickets');
    expect(sync).not.toHaveBeenCalled();

    const bad = capture();
    expect(await runSyncCli(['--provider', 'svn'], { ...bad.deps, sync })).toBe(1);
    expect(bad.stderr[0]).toContain('--provider must be one of');
  });
});
