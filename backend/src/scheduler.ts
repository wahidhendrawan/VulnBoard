/**
 * Opt-in in-process schedulers for the backend server.
 *
 * Both jobs are disabled by default so tests, the Docker smoke test and
 * air-gapped deployments make no outbound calls unless an operator enables
 * them:
 *  - THREAT_INTEL_REFRESH_ENABLED=true refreshes EPSS/KEV;
 *  - TICKET_SYNC_ENABLED=true polls linked Jira/Linear/GitHub tickets.
 *
 * For multi-replica or cron-driven deployments, prefer the CLI scripts or the
 * `/api/automation/*` endpoints and leave these flags off. The timers are
 * unref'd and scheduled after the previous run completes.
 */
import {
  resolveThreatRefreshSchedulerConfig,
  startThreatIntelRefreshScheduler,
} from './services/threatIntelRefresh';
import {
  resolveTicketSyncSchedulerConfig,
  startTicketSyncScheduler,
} from './services/ticketSync';

export interface SchedulerStartOptions {
  env?: Record<string, string | undefined>;
  logger?: (message: string) => void;
  refreshThreatIntel?: () => Promise<unknown>;
  syncTickets?: () => Promise<unknown>;
  runOnStart?: boolean;
}

export interface SchedulersHandle {
  stop(): void;
}

/** Start whichever schedulers are enabled; returns null when none are. */
export function startSchedulers(options: SchedulerStartOptions = {}): SchedulersHandle | null {
  const env = options.env ?? process.env;
  const logger = options.logger ?? ((message: string) => console.log(message));
  const handles: Array<{ stop(): void }> = [];

  const threatConfig = resolveThreatRefreshSchedulerConfig(env);
  if (threatConfig) {
    const handle = startThreatIntelRefreshScheduler({
      env,
      logger,
      refresh: options.refreshThreatIntel,
      runOnStart: options.runOnStart,
    });
    if (handle) {
      handles.push(handle);
      logger(
        `[scheduler] threat-intel refresh enabled (every ${threatConfig.intervalMinutes} min, `
        + `tenant: ${threatConfig.tenantId ?? 'all'}).`,
      );
    }
  }

  const ticketConfig = resolveTicketSyncSchedulerConfig(env);
  if (ticketConfig) {
    const handle = startTicketSyncScheduler({
      env,
      logger,
      sync: options.syncTickets,
      runOnStart: options.runOnStart,
    });
    if (handle) {
      handles.push(handle);
      logger(
        `[scheduler] ticket sync enabled (every ${ticketConfig.intervalMinutes} min, `
        + `tenant: ${ticketConfig.tenantId ?? 'all'}, auto-close: ${ticketConfig.autoClose}, `
        + `comment: ${ticketConfig.comment}).`,
      );
    }
  }

  if (handles.length === 0) return null;
  return {
    stop(): void {
      for (const handle of handles) handle.stop();
    },
  };
}
