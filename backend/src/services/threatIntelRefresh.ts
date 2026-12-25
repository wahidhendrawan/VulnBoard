/**
 * Scheduled EPSS / CISA KEV refresh.
 *
 * The refresh cycle downloads the public feeds, keeps only entries for the
 * CVEs present in the scoped findings (the EPSS catalog has 400k+ rows), and
 * applies them through the same validated planner as `POST /api/findings/enrich`.
 * When the KEV feed is present and non-empty, findings whose CVE is no longer
 * listed have their KEV flags cleared, so a scheduled refresh reflects the
 * current catalog instead of accumulating stale flags.
 *
 * Feed URLs come from the environment only (never from a request) and must use
 * https:// unless THREAT_INTEL_ALLOW_HTTP=true is set for a trusted mirror.
 * Embedded credentials in a URL are refused and feed URLs/tokens are never
 * logged or written to the database.
 *
 * Entry points:
 *  - `refreshThreatIntel()` for the CLI (`npm run threat-intel:refresh`) and
 *    the `/api/automation/threat-intel/refresh` endpoint;
 *  - `startThreatIntelRefreshScheduler()` for the opt-in in-process schedule
 *    (`THREAT_INTEL_REFRESH_ENABLED=true`).
 */
import { gunzipSync } from 'zlib';
import type { Request } from 'express';
import type { Prisma } from '@prisma/client';
import { db } from '../db';
import { auditLog } from './audit';
import { tryAcquireJobLock } from './jobLock';
import { buildScopedThreatIntelSnapshot, ThreatIntelFormatError } from './threatIntel';
import {
  applyThreatIntelSnapshot,
  type ThreatIntelFinding,
  type ThreatIntelTenantSummary,
} from './threatIntelApply';
import { VULNBOARD_VERSION } from '../version';

export const DEFAULT_EPSS_FEED_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
export const DEFAULT_KEV_FEED_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

export const DEFAULT_REFRESH_INTERVAL_MINUTES = 1440;
export const MIN_REFRESH_INTERVAL_MINUTES = 15;
export const MAX_REFRESH_INTERVAL_MINUTES = 10080;
export const DEFAULT_FEED_TIMEOUT_MS = 30_000;
export const DEFAULT_MAX_FEED_BYTES = 64 * 1024 * 1024;
export const DEFAULT_MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024;

const REFRESH_LOCK = 'threat-intel-refresh';
const DEFAULT_ACTOR = 'automation:threat-intel-refresh';

export type ThreatIntelEnv = Record<string, string | undefined>;

/** Minimal fetch shape used for feed downloads; tests inject a fake. */
export type FeedFetchLike = (
  input: string,
  init?: { headers?: Record<string, string>; signal?: AbortSignal },
) => Promise<{ ok: boolean; status: number; arrayBuffer(): Promise<ArrayBuffer> }>;

/** Carries the HTTP status the automation route should return. */
export class ThreatIntelRefreshError extends Error {
  statusCode: number;

  constructor(message: string, statusCode = 502) {
    super(message);
    this.name = 'ThreatIntelRefreshError';
    this.statusCode = statusCode;
  }
}

export interface ThreatIntelRefreshConfig {
  epssUrl: string;
  kevUrl: string;
  allowHttp: boolean;
  /** Restrict the refresh to one tenant; null means every tenant. */
  tenantId: string | null;
  clearStaleKev: boolean;
  timeoutMs: number;
  maxFeedBytes: number;
  maxUncompressedBytes: number;
}

export interface ThreatRefreshSchedulerConfig {
  intervalMinutes: number;
  tenantId: string | null;
  runOnStart: boolean;
}

export interface ThreatIntelRefreshAuditOptions {
  req?: Request;
  actorSub?: string;
  actorEmail?: string;
  trigger?: string;
}

export interface ThreatIntelRefreshOptions {
  env?: ThreatIntelEnv;
  fetchImpl?: FeedFetchLike;
  now?: Date;
  /** Override the configured tenant scope; null refreshes every tenant. */
  tenantId?: string | null;
  /** Override the EPSS URL; null skips the EPSS feed. */
  epssUrl?: string | null;
  /** Override the KEV URL; null skips the KEV feed. */
  kevUrl?: string | null;
  /** Override THREAT_INTEL_CLEAR_STALE_KEV. */
  clearStaleKev?: boolean;
  /** Fetch, parse and plan, but do not write findings, activities or audit rows. */
  dryRun?: boolean;
  audit?: ThreatIntelRefreshAuditOptions;
}

export interface ThreatIntelRefreshSummary {
  refreshedAt: string;
  tenantId: string | null;
  dryRun: boolean;
  /** Rows in the downloaded feeds (before filtering to findings' CVEs). */
  feedEntries: { epss: number; kev: number };
  /** Entries retained for the scoped findings. */
  relevantEntries: { epss: number; kev: number };
  findingsInScope: number;
  findingsMatched: number;
  findingsUpdated: number;
  epssUpdated: number;
  kevUpdated: number;
  kevCleared: number;
  unchanged: number;
  byTenant: Record<string, ThreatIntelTenantSummary>;
  skipped?: 'no-findings-with-cve';
}

function readInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}

/** Resolve refresh settings from the environment; feed URLs and limits never come from requests. */
export function resolveThreatIntelRefreshConfig(env: ThreatIntelEnv = process.env): ThreatIntelRefreshConfig {
  return {
    epssUrl: env.THREAT_INTEL_EPSS_URL?.trim() || DEFAULT_EPSS_FEED_URL,
    kevUrl: env.THREAT_INTEL_KEV_URL?.trim() || DEFAULT_KEV_FEED_URL,
    allowHttp: env.THREAT_INTEL_ALLOW_HTTP === 'true',
    tenantId: env.THREAT_INTEL_REFRESH_TENANT?.trim() || null,
    clearStaleKev: env.THREAT_INTEL_CLEAR_STALE_KEV !== 'false',
    timeoutMs: readInt(env.THREAT_INTEL_FEED_TIMEOUT_MS, DEFAULT_FEED_TIMEOUT_MS, 1_000, 120_000),
    maxFeedBytes: readInt(env.THREAT_INTEL_MAX_FEED_BYTES, DEFAULT_MAX_FEED_BYTES, 1_024, 512 * 1024 * 1024),
    maxUncompressedBytes: readInt(
      env.THREAT_INTEL_MAX_UNCOMPRESSED_BYTES,
      DEFAULT_MAX_UNCOMPRESSED_BYTES,
      1_024,
      1024 * 1024 * 1024,
    ),
  };
}

/** Scheduler settings, or null when THREAT_INTEL_REFRESH_ENABLED is not `true`. */
export function resolveThreatRefreshSchedulerConfig(env: ThreatIntelEnv = process.env): ThreatRefreshSchedulerConfig | null {
  if (env.THREAT_INTEL_REFRESH_ENABLED !== 'true') return null;
  return {
    intervalMinutes: readInt(
      env.THREAT_INTEL_REFRESH_INTERVAL_MINUTES,
      DEFAULT_REFRESH_INTERVAL_MINUTES,
      MIN_REFRESH_INTERVAL_MINUTES,
      MAX_REFRESH_INTERVAL_MINUTES,
    ),
    tenantId: env.THREAT_INTEL_REFRESH_TENANT?.trim() || null,
    runOnStart: env.THREAT_INTEL_REFRESH_ON_START !== 'false',
  };
}

function validateFeedUrl(raw: string, variable: string, allowHttp: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new ThreatIntelRefreshError(`${variable} must be a valid URL.`, 500);
  }
  if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) {
    throw new ThreatIntelRefreshError(
      `${variable} must use https:// (set THREAT_INTEL_ALLOW_HTTP=true only for a trusted internal mirror).`,
      500,
    );
  }
  if (parsed.username || parsed.password) {
    throw new ThreatIntelRefreshError(`${variable} must not embed credentials.`, 500);
  }
  return parsed.toString();
}

function isGzip(bytes: Buffer): boolean {
  return bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
}

/**
 * Download one feed and return its text. Gzip payloads are detected from their
 * magic bytes (the EPSS file is served as `binary/octet-stream` rather than
 * with a Content-Encoding header) and decompressed with bounded output.
 */
async function fetchFeedText(
  label: 'EPSS' | 'KEV',
  url: string,
  fetchImpl: FeedFetchLike,
  options: { timeoutMs: number; maxFeedBytes: number; maxUncompressedBytes: number },
): Promise<string> {
  let response: { ok: boolean; status: number; arrayBuffer(): Promise<ArrayBuffer> };
  try {
    response = await fetchImpl(url, {
      headers: {
        Accept: label === 'EPSS' ? 'text/csv, application/gzip, */*' : 'application/json, */*',
        'User-Agent': `VulnBoard/${VULNBOARD_VERSION}`,
      },
      signal: AbortSignal.timeout(options.timeoutMs),
    });
  } catch {
    throw new ThreatIntelRefreshError(`The ${label} feed could not be downloaded.`, 502);
  }
  if (!response.ok) {
    throw new ThreatIntelRefreshError(`The ${label} feed request failed (HTTP ${response.status}).`, 502);
  }

  let raw: Buffer;
  try {
    raw = Buffer.from(await response.arrayBuffer());
  } catch {
    throw new ThreatIntelRefreshError(`The ${label} feed response could not be read.`, 502);
  }
  if (raw.length === 0) {
    throw new ThreatIntelRefreshError(`The ${label} feed was empty.`, 502);
  }
  if (raw.length > options.maxFeedBytes) {
    throw new ThreatIntelRefreshError(
      `The ${label} feed exceeds the ${Math.round(options.maxFeedBytes / (1024 * 1024))} MiB download limit.`,
      502,
    );
  }

  let content: Buffer = raw;
  if (isGzip(raw)) {
    try {
      content = gunzipSync(raw, { maxOutputLength: options.maxUncompressedBytes });
    } catch {
      throw new ThreatIntelRefreshError(
        `The ${label} feed could not be decompressed within the ${Math.round(options.maxUncompressedBytes / (1024 * 1024))} MiB limit.`,
        502,
      );
    }
  }
  const text = content.toString('utf8').replace(/^\uFEFF/, '');
  if (text.trim().length === 0) {
    throw new ThreatIntelRefreshError(`The ${label} feed was empty.`, 502);
  }
  return text;
}

function emptyTenantSummary(): ThreatIntelTenantSummary {
  return { findingsMatched: 0, findingsUpdated: 0, epssUpdated: 0, kevUpdated: 0, kevCleared: 0, unchanged: 0 };
}

async function writeRefreshAudit(
  summary: ThreatIntelRefreshSummary,
  audit: ThreatIntelRefreshAuditOptions | undefined,
): Promise<void> {
  const entries = Object.entries(summary.byTenant);
  if (entries.length === 0) {
    if (!summary.tenantId) return;
    entries.push([summary.tenantId, emptyTenantSummary()]);
  }
  for (const [tenantId, counts] of entries) {
    await auditLog(audit?.req, {
      action: 'finding.enrich_refresh',
      status: 'succeeded',
      actorSub: audit?.actorSub ?? DEFAULT_ACTOR,
      actorEmail: audit?.actorEmail ?? DEFAULT_ACTOR,
      tenantId,
      metadata: {
        trigger: audit?.trigger ?? 'automation',
        dry_run: summary.dryRun,
        skipped: summary.skipped ?? null,
        findings_in_scope: summary.findingsInScope,
        feed_entries: summary.feedEntries,
        tenant: counts,
      },
    });
  }
}

/**
 * Run one EPSS/KEV refresh cycle. Each feed is downloaded at most once; a
 * failed or malformed feed aborts the run before anything is written so a bad
 * feed cannot clear KEV flags. Overlapping runs in the same process are
 * rejected with HTTP 409.
 */
export async function refreshThreatIntel(options: ThreatIntelRefreshOptions = {}): Promise<ThreatIntelRefreshSummary> {
  const env = options.env ?? process.env;
  const config = resolveThreatIntelRefreshConfig(env);
  const tenantId = options.tenantId !== undefined ? options.tenantId : config.tenantId;
  const dryRun = options.dryRun === true;
  const now = options.now ?? new Date();

  const epssRequested = options.epssUrl !== null;
  const kevRequested = options.kevUrl !== null;
  if (!epssRequested && !kevRequested) {
    throw new ThreatIntelRefreshError('At least one of the EPSS or KEV feeds must be enabled.', 500);
  }
  const epssUrl = epssRequested
    ? validateFeedUrl(options.epssUrl ?? config.epssUrl, 'THREAT_INTEL_EPSS_URL', config.allowHttp)
    : null;
  const kevUrl = kevRequested
    ? validateFeedUrl(options.kevUrl ?? config.kevUrl, 'THREAT_INTEL_KEV_URL', config.allowHttp)
    : null;

  const release = tryAcquireJobLock(REFRESH_LOCK);
  if (!release) {
    throw new ThreatIntelRefreshError('A threat-intel refresh is already running.', 409);
  }

  try {
    const where: Prisma.FindingWhereInput = { cve: { not: null } };
    if (tenantId) where.tenantId = tenantId;
    const findings = await db.finding.findMany({ where }) as ThreatIntelFinding[];
    const candidates = findings.filter((finding) => Boolean(finding.cve && finding.cve.trim()));
    const cveFilter = new Set(candidates.map((finding) => finding.cve!.trim().toUpperCase()));

    const baseSummary = {
      refreshedAt: now.toISOString(),
      tenantId,
      dryRun,
      feedEntries: { epss: 0, kev: 0 },
      relevantEntries: { epss: 0, kev: 0 },
      findingsInScope: candidates.length,
      findingsMatched: 0,
      findingsUpdated: 0,
      epssUpdated: 0,
      kevUpdated: 0,
      kevCleared: 0,
      unchanged: 0,
      byTenant: {},
    } satisfies ThreatIntelRefreshSummary;

    if (candidates.length === 0) {
      const skipped: ThreatIntelRefreshSummary = { ...baseSummary, skipped: 'no-findings-with-cve' };
      if (!dryRun) await writeRefreshAudit(skipped, options.audit);
      return skipped;
    }

    const fetchImpl = options.fetchImpl ?? (globalThis.fetch as unknown as FeedFetchLike | undefined);
    if (typeof fetchImpl !== 'function') {
      throw new ThreatIntelRefreshError('No fetch implementation is available in this Node.js runtime.', 500);
    }

    const feedOptions = {
      timeoutMs: config.timeoutMs,
      maxFeedBytes: config.maxFeedBytes,
      maxUncompressedBytes: config.maxUncompressedBytes,
    };
    let epssCsv: string | undefined;
    let kevJson: string | undefined;
    try {
      [epssCsv, kevJson] = await Promise.all([
        epssUrl ? fetchFeedText('EPSS', epssUrl, fetchImpl, feedOptions) : Promise.resolve(undefined),
        kevUrl ? fetchFeedText('KEV', kevUrl, fetchImpl, feedOptions) : Promise.resolve(undefined),
      ]);
    } catch (error) {
      if (error instanceof ThreatIntelRefreshError) throw error;
      throw new ThreatIntelRefreshError('The threat-intel feeds could not be downloaded.', 502);
    }

    let scoped;
    try {
      scoped = buildScopedThreatIntelSnapshot({ epssCsv, kevJson, cveFilter });
    } catch (error) {
      if (error instanceof ThreatIntelFormatError) {
        throw new ThreatIntelRefreshError(`Threat-intel feed is invalid: ${error.message}`, 502);
      }
      throw error;
    }

    const clearStaleKev = (options.clearStaleKev ?? config.clearStaleKev)
      && kevRequested
      && scoped.feedCounts.kev > 0;
    const applied = await applyThreatIntelSnapshot({
      snapshot: scoped.snapshot,
      findings: candidates,
      actor: { id: null, email: DEFAULT_ACTOR },
      source: 'threat-intel-refresh',
      now,
      dryRun,
      clearStaleKev,
    });

    const summary: ThreatIntelRefreshSummary = {
      ...baseSummary,
      feedEntries: scoped.feedCounts,
      relevantEntries: { epss: applied.epssEntries, kev: applied.kevEntries },
      findingsInScope: candidates.length,
      findingsMatched: applied.findingsMatched,
      findingsUpdated: applied.findingsUpdated,
      epssUpdated: applied.epssUpdated,
      kevUpdated: applied.kevUpdated,
      kevCleared: applied.kevCleared,
      unchanged: applied.unchanged,
      byTenant: applied.byTenant,
    };
    if (!dryRun) await writeRefreshAudit(summary, options.audit);
    return summary;
  } finally {
    release();
  }
}

export interface SchedulerHandle {
  stop(): void;
  runNow(): Promise<void>;
}

export interface ThreatRefreshSchedulerOptions {
  env?: ThreatIntelEnv;
  /** Override the run function (tests); defaults to `refreshThreatIntel` with the resolved scope. */
  refresh?: () => Promise<unknown>;
  logger?: (message: string) => void;
  runOnStart?: boolean;
  /** Override the interval (tests); defaults to the configured minutes. */
  intervalMs?: number;
}

/**
 * Start the opt-in in-process refresh schedule. The timer is unref'd so it
 * never keeps a CLI/test process alive, and the next run is scheduled only
 * after the previous one finishes so cycles cannot overlap.
 */
export function startThreatIntelRefreshScheduler(
  options: ThreatRefreshSchedulerOptions = {},
): SchedulerHandle | null {
  const env = options.env ?? process.env;
  const config = resolveThreatRefreshSchedulerConfig(env);
  if (!config) return null;
  const logger = options.logger ?? ((message: string) => console.log(message));
  const intervalMs = options.intervalMs ?? config.intervalMinutes * 60_000;
  const run = options.refresh ?? (() => refreshThreatIntel({
    env,
    tenantId: config.tenantId,
    audit: { trigger: 'scheduler' },
  }));

  let stopped = false;
  let timer: NodeJS.Timeout | null = null;
  let running = false;

  const execute = async (): Promise<void> => {
    if (stopped || running) return;
    running = true;
    try {
      const summary = await run() as ThreatIntelRefreshSummary | undefined;
      if (summary) {
        logger(
          `[scheduler] threat-intel refresh: ${summary.findingsUpdated} finding(s) updated, `
          + `${summary.kevCleared} KEV flag(s) cleared.`,
        );
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'unknown error';
      logger(`[scheduler] threat-intel refresh failed: ${message}`);
    } finally {
      running = false;
      if (!stopped) schedule();
    }
  };

  const schedule = (): void => {
    if (stopped) return;
    timer = setTimeout(() => {
      timer = null;
      void execute();
    }, intervalMs);
    timer.unref?.();
  };

  const runOnStart = options.runOnStart ?? config.runOnStart;
  if (runOnStart) void execute();
  else schedule();

  return {
    stop(): void {
      stopped = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    },
    runNow: execute,
  };
}
