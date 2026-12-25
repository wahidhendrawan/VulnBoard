#!/usr/bin/env node
/**
 * Run one scheduled EPSS / CISA KEV refresh against the VulnBoard database.
 *
 * Usage:
 *   npm run threat-intel:refresh -- [--tenant <id>] [--dry-run]
 *   npm run threat-intel:refresh -- --epss-only --dry-run
 *
 * The command downloads the public feeds itself (see
 * src/services/threatIntelRefresh.ts for the default URLs, environment
 * overrides and size/timeout guards), applies the snapshot to findings in
 * scope and prints a JSON summary to stdout. Use it from cron/systemd, while
 * `THREAT_INTEL_REFRESH_ENABLED=true` enables the in-process schedule and
 * `POST /api/automation/threat-intel/refresh` exposes the same job to CI.
 * In the production image (where dev dependencies are pruned) run the compiled
 * script instead: `node dist/scripts/refreshThreatIntel.js`.
 *
 * No credentials are required for the public feeds, and feed URLs are never
 * printed or stored.
 */
import { db } from '../db';
import {
  refreshThreatIntel,
  type ThreatIntelRefreshOptions,
  type ThreatIntelRefreshSummary,
} from '../services/threatIntelRefresh';

export interface RefreshCliArgs {
  tenantId?: string;
  epssUrl?: string;
  kevUrl?: string;
  epssOnly: boolean;
  kevOnly: boolean;
  clearStaleKev?: boolean;
  dryRun: boolean;
  help: boolean;
}

export interface RefreshCliDeps {
  refresh?: (options: ThreatIntelRefreshOptions) => Promise<ThreatIntelRefreshSummary>;
  disconnect?: () => Promise<void>;
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
}

const USAGE = `Usage: refreshThreatIntel [options]

Download FIRST EPSS and CISA KEV feeds and enrich findings in scope with the
latest EPSS scores/percentiles and KEV listing metadata. Findings whose CVE
left the KEV catalog have their KEV flags cleared when the KEV feed is used.

Options:
  --tenant <id>          Restrict the refresh to one tenant (default: all tenants
                         or THREAT_INTEL_REFRESH_TENANT)
  --epss-url <url>       Override THREAT_INTEL_EPSS_URL
  --kev-url <url>        Override THREAT_INTEL_KEV_URL
  --epss-only            Refresh EPSS only (skips KEV and stale KEV clearing)
  --kev-only             Refresh KEV only (skips EPSS)
  --no-clear-stale-kev   Do not clear KEV flags for CVEs missing from the feed
  --dry-run              Download and plan without writing findings or audit rows
  -h, --help             Show this help
`;

/** Parse CLI arguments without touching the environment or network. */
export function parseRefreshArgs(argv: string[]): RefreshCliArgs {
  const args: RefreshCliArgs = {
    epssOnly: false,
    kevOnly: false,
    dryRun: false,
    help: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const next = (): string => {
      const value = argv[index + 1];
      if (!value || value.startsWith('--')) throw new Error(`Missing value for ${argument}`);
      index += 1;
      return value;
    };
    if (argument === '--tenant') args.tenantId = next();
    else if (argument === '--epss-url') args.epssUrl = next();
    else if (argument === '--kev-url') args.kevUrl = next();
    else if (argument === '--epss-only') args.epssOnly = true;
    else if (argument === '--kev-only') args.kevOnly = true;
    else if (argument === '--no-clear-stale-kev') args.clearStaleKev = false;
    else if (argument === '--dry-run') args.dryRun = true;
    else if (argument === '--help' || argument === '-h') args.help = true;
    else throw new Error(`Unknown argument: ${argument}`);
  }
  if (args.epssOnly && args.kevOnly) throw new Error('Use either --epss-only or --kev-only, not both.');
  if (args.kevOnly && args.kevUrl) throw new Error('--kev-url cannot be combined with --kev-only.');
  if (args.epssOnly && args.epssUrl) throw new Error('--epss-url cannot be combined with --epss-only.');
  return args;
}

/** Execute the CLI; returns the process exit code (0 success, 1 failure). */
export async function runRefreshCli(argv: string[], deps: RefreshCliDeps = {}): Promise<number> {
  const stdout = deps.stdout ?? ((text: string) => process.stdout.write(`${text}\n`));
  const stderr = deps.stderr ?? ((text: string) => process.stderr.write(`${text}\n`));
  let args: RefreshCliArgs;
  try {
    args = parseRefreshArgs(argv);
  } catch (error) {
    stderr((error as Error).message);
    return 1;
  }
  if (args.help) {
    stdout(USAGE);
    return 0;
  }

  const refresh = deps.refresh ?? refreshThreatIntel;
  const disconnect = deps.disconnect ?? (() => db.$disconnect());
  try {
    const summary = await refresh({
      tenantId: args.tenantId,
      epssUrl: args.kevOnly ? null : args.epssUrl,
      kevUrl: args.epssOnly ? null : args.kevUrl,
      clearStaleKev: args.clearStaleKev,
      dryRun: args.dryRun,
      audit: { trigger: 'cli' },
    });
    stdout(JSON.stringify(summary, null, 2));
    stderr(
      `[threat-intel] ${args.dryRun ? 'dry run: ' : ''}${summary.findingsUpdated} finding(s) updated, `
      + `${summary.kevCleared} KEV flag(s) cleared, ${summary.unchanged} unchanged.`,
    );
    return 0;
  } catch (error) {
    stderr(`Threat-intel refresh failed: ${error instanceof Error ? error.message : 'unknown error'}`);
    return 1;
  } finally {
    try {
      await disconnect();
    } catch {
      // Disconnecting is best-effort; the exit code reflects the refresh result.
    }
  }
}

if (require.main === module) {
  void runRefreshCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
