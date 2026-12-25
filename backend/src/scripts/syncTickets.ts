#!/usr/bin/env node
/**
 * Poll linked Jira / Linear / GitHub tickets once and reconcile them with the
 * VulnBoard remediation state.
 *
 * Usage:
 *   npm run tickets:sync -- [--tenant <id>] [--provider github|jira|linear]
 *                            [--no-auto-close] [--no-comment]
 *
 * Uses the same provider environment variables as ticket creation
 * (`GITHUB_TICKET_*`, `JIRA_*`, `LINEAR_*`). See src/services/ticketSync.ts
 * for the exact behaviour: state changes are recorded on the finding timeline,
 * closed findings can comment on and close their still-open ticket, and a
 * closed ticket never auto-resolves a finding. Provider credentials are never
 * printed or stored.
 * In the production image (where dev dependencies are pruned) run the compiled
 * script instead: `node dist/scripts/syncTickets.js`.
 */
import { db } from '../db';
import {
  redactTicketSecrets,
  syncTickets,
  type SyncableProvider,
  type TicketSyncOptions,
  type TicketSyncSummary,
} from '../services/ticketSync';

export interface SyncCliArgs {
  tenantId?: string;
  provider?: SyncableProvider;
  autoClose?: boolean;
  comment?: boolean;
  help: boolean;
}

export interface SyncCliDeps {
  sync?: (options: TicketSyncOptions) => Promise<TicketSyncSummary>;
  disconnect?: () => Promise<void>;
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
}

const USAGE = `Usage: syncTickets [options]

Poll linked Jira, Linear and GitHub tickets and reconcile them with VulnBoard:
record remote state changes on the finding timeline, post a remediation update
comment for findings closed in VulnBoard, and auto-close their still-open
tickets. A closed ticket never resolves a finding (the retest gate stays
authoritative).

Options:
  --tenant <id>                 Restrict the sync to one tenant (default: all
                                tenants or TICKET_SYNC_TENANT)
  --provider <name>             Sync only github, jira or linear
  --no-auto-close               Do not close remote tickets for closed findings
  --no-comment                  Do not post remediation update comments
  -h, --help                    Show this help

Provider credentials come from the environment (the same variables used to
create tickets); a provider is skipped unless it is fully configured.
`;

const PROVIDERS: readonly SyncableProvider[] = ['github', 'jira', 'linear'];

/** Parse CLI arguments without touching the environment or network. */
export function parseSyncArgs(argv: string[]): SyncCliArgs {
  const args: SyncCliArgs = { help: false };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const next = (): string => {
      const value = argv[index + 1];
      if (!value || value.startsWith('--')) throw new Error(`Missing value for ${argument}`);
      index += 1;
      return value;
    };
    if (argument === '--tenant') args.tenantId = next();
    else if (argument === '--provider') {
      const value = next().toLowerCase();
      if (!PROVIDERS.includes(value as SyncableProvider)) {
        throw new Error('--provider must be one of: github, jira, linear');
      }
      args.provider = value as SyncableProvider;
    } else if (argument === '--no-auto-close') args.autoClose = false;
    else if (argument === '--no-comment') args.comment = false;
    else if (argument === '--help' || argument === '-h') args.help = true;
    else throw new Error(`Unknown argument: ${argument}`);
  }
  return args;
}

/** Execute the CLI; returns the process exit code (0 success, 1 failure/failed tickets). */
export async function runSyncCli(argv: string[], deps: SyncCliDeps = {}): Promise<number> {
  const stdout = deps.stdout ?? ((text: string) => process.stdout.write(`${text}\n`));
  const stderr = deps.stderr ?? ((text: string) => process.stderr.write(`${text}\n`));
  let args: SyncCliArgs;
  try {
    args = parseSyncArgs(argv);
  } catch (error) {
    stderr((error as Error).message);
    return 1;
  }
  if (args.help) {
    stdout(USAGE);
    return 0;
  }

  const sync = deps.sync ?? syncTickets;
  const disconnect = deps.disconnect ?? (() => db.$disconnect());
  try {
    const summary = await sync({
      tenantId: args.tenantId,
      provider: args.provider,
      autoClose: args.autoClose,
      comment: args.comment,
      audit: { trigger: 'cli' },
    });
    stdout(JSON.stringify(summary, null, 2));
    if (summary.skipped === 'no-configured-provider') {
      stderr('[ticket-sync] No ticket provider is configured; nothing to sync.');
      return 0;
    }
    stderr(
      `[ticket-sync] ${summary.linkedFindings} linked ticket(s): ${summary.stateSynced} state update(s), `
      + `${summary.commentsPosted} comment(s), ${summary.autoClosed} auto-close(s), ${summary.failed} failure(s).`,
    );
    return summary.failed > 0 ? 1 : 0;
  } catch (error) {
    const message = error instanceof Error ? error.message : 'unknown error';
    stderr(`Ticket sync failed: ${redactTicketSecrets(message)}`);
    return 1;
  } finally {
    try {
      await disconnect();
    } catch {
      // Disconnecting is best-effort; the exit code reflects the sync result.
    }
  }
}

if (require.main === module) {
  void runSyncCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
