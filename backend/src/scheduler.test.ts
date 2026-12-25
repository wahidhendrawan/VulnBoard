import { startSchedulers } from './scheduler';

describe('startSchedulers', () => {
  afterEach(() => {
    jest.useRealTimers();
  });

  it('returns null and logs nothing when no scheduler flag is enabled', () => {
    const logs: string[] = [];
    const handle = startSchedulers({ env: {}, logger: (message) => logs.push(message) });
    expect(handle).toBeNull();
    expect(logs).toEqual([]);
  });

  it('starts both enabled jobs, logs their settings and never logs credentials', async () => {
    jest.useFakeTimers();
    const logs: string[] = [];
    const refresh = jest.fn().mockResolvedValue({ findingsUpdated: 1, kevCleared: 0 });
    const sync = jest.fn().mockResolvedValue({ stateSynced: 1, commentsPosted: 0, autoClosed: 0, failed: 0 });
    const handle = startSchedulers({
      env: {
        THREAT_INTEL_REFRESH_ENABLED: 'true',
        TICKET_SYNC_ENABLED: 'true',
        GITHUB_TICKET_TOKEN: 'ghp_sync_token',
        GITHUB_TICKET_REPO: 'acme/portal',
        JIRA_API_TOKEN: 'jira-sync-token',
      },
      logger: (message) => logs.push(message),
      refreshThreatIntel: refresh,
      syncTickets: sync,
      runOnStart: true,
    });
    expect(handle).not.toBeNull();
    await jest.advanceTimersByTimeAsync(0);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(sync).toHaveBeenCalledTimes(1);
    expect(logs.some((line) => line.includes('threat-intel refresh enabled'))).toBe(true);
    expect(logs.some((line) => line.includes('ticket sync enabled'))).toBe(true);
    expect(logs.join('\n')).not.toContain('ghp_sync_token');
    expect(logs.join('\n')).not.toContain('jira-sync-token');
    handle!.stop();
  });

  it('starts only the job whose flag is enabled', async () => {
    jest.useFakeTimers();
    const refresh = jest.fn().mockResolvedValue({ findingsUpdated: 0, kevCleared: 0 });
    const sync = jest.fn().mockResolvedValue({ stateSynced: 0, commentsPosted: 0, autoClosed: 0, failed: 0 });
    const handle = startSchedulers({
      env: { TICKET_SYNC_ENABLED: 'true' },
      logger: () => undefined,
      refreshThreatIntel: refresh,
      syncTickets: sync,
      runOnStart: true,
    });
    expect(handle).not.toBeNull();
    await jest.advanceTimersByTimeAsync(0);
    expect(refresh).not.toHaveBeenCalled();
    expect(sync).toHaveBeenCalledTimes(1);
    handle!.stop();
  });
});
