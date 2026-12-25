/**
 * Ticket state sync for linked Jira, Linear and GitHub tickets.
 *
 * Polling is intentionally one-way-safe:
 *  - the remote ticket state is recorded on the finding timeline
 *    (`ticket.synced`) whenever it is first observed or changes;
 *  - when a finding is closed in VulnBoard (`resolved`, `accepted`,
 *    `false_positive`) and its ticket is still open, VulnBoard can post a
 *    remediation update comment (`ticket.commented`) and close the ticket
 *    (`ticket.auto_closed`);
 *  - a closed ticket never auto-resolves a finding: the retest-gated workflow
 *    stays authoritative, and a closed ticket on an open finding is only
 *    counted/reported (`remoteClosedOpenFindings`);
 *  - once VulnBoard has auto-closed a ticket for a closure, a manual reopen is
 *    respected and the ticket is not closed again for that closure.
 *
 * Provider credentials come from the environment only (the same variables as
 * ticket creation). Requests go to fixed provider endpoints; GitHub tickets
 * must point at the configured `GITHUB_TICKET_REPO`, Jira tickets at the
 * configured `JIRA_BASE_URL`, and Linear tickets at `linear.app` in
 * `LINEAR_TEAM_ID`. Tokens are
 * never stored, returned or logged: error messages are sanitized and any
 * configured secret value is redacted from them.
 *
 * Idempotency is tracked with `FindingActivity` rows (no schema migration):
 * a `ticket.commented` row keyed by the finding's closure prevents duplicate
 * comments when a previous close failed, and a `ticket.auto_closed` row makes
 * the auto-close a one-time action per closure.
 */
import type { Request } from 'express';
import type { Prisma } from '@prisma/client';
import { db } from '../db';
import { auditLog } from './audit';
import { tryAcquireJobLock } from './jobLock';
import { isFindingClosed, withRisk, type RiskFinding } from './risk';
import { inferTicketProvider } from './remediation';
import {
  extractProviderMessage,
  GITHUB_REPO_PATTERN,
  JIRA_KEY_PATTERN,
  readGithubConfig,
  readJiraConfig,
  readLinearConfig,
  readPublicUrl,
  recordOf,
  requestJson,
  sanitizeMessage,
  TICKET_CREATION_PROVIDERS,
  TicketError,
  TicketProviderConfigError,
  TicketProviderRequestError,
  ticketProviderMissing,
  type FetchLike,
  type GithubConfig,
  type JiraConfig,
  type LinearConfig,
  type TicketEnv,
} from './ticketProviders';
import { VULNBOARD_URL, VULNBOARD_VERSION } from '../version';

export type SyncableProvider = 'github' | 'jira' | 'linear';

const SYNCABLE_PROVIDERS = TICKET_CREATION_PROVIDERS;
const SYNC_LOCK = 'ticket-sync';
const DEFAULT_ACTOR = 'automation:ticket-sync';
const COMMENT_LIMIT = 8_000;
const TITLE_LIMIT = 250;
const MAX_REPORTED_ERRORS = 50;
const LINEAR_IDENTIFIER_PATTERN = /^[A-Z][A-Z0-9_]*-\d+$/;
const GITHUB_ISSUE_URL_PATTERN = /^\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/issues\/(\d+)\/?$/;

export const DEFAULT_TICKET_SYNC_INTERVAL_MINUTES = 15;
export const MIN_TICKET_SYNC_INTERVAL_MINUTES = 5;
export const MAX_TICKET_SYNC_INTERVAL_MINUTES = 1440;

export interface TicketSyncFinding extends RiskFinding {
  id: string;
  tenantId: string;
  title: string;
}

export interface TicketSyncOptions {
  env?: TicketEnv;
  fetchImpl?: FetchLike;
  now?: Date;
  /** Restrict the sync to one tenant; null (default) covers every tenant. */
  tenantId?: string | null;
  /** Sync only this provider; defaults to every configured provider. */
  provider?: SyncableProvider;
  /** Close remote tickets for findings that are closed in VulnBoard. Default true. */
  autoClose?: boolean;
  /** Post a comment before closing / for closed findings. Default true. */
  comment?: boolean;
  audit?: TicketSyncAuditOptions;
}

export interface TicketSyncAuditOptions {
  req?: Request;
  actorSub?: string;
  actorEmail?: string;
  trigger?: string;
}

export interface TicketSyncProviderStatus {
  configured: SyncableProvider[];
  unconfigured: SyncableProvider[];
  /** Missing environment variable names per unconfigured provider (values are never included). */
  missing: Partial<Record<SyncableProvider, string[]>>;
  configErrors: { provider: SyncableProvider; message: string }[];
}

export interface TicketSyncTenantSummary {
  linkedFindings: number;
  stateSynced: number;
  commentsPosted: number;
  autoClosed: number;
  failed: number;
}

export interface TicketSyncErrorItem {
  findingId: string;
  provider: SyncableProvider;
  ticketKey: string | null;
  message: string;
}

export interface TicketSyncSummary {
  syncedAt: string;
  tenantId: string | null;
  autoClose: boolean;
  comment: boolean;
  providers: TicketSyncProviderStatus;
  findingsScanned: number;
  linkedFindings: number;
  skippedUnsupportedProvider: number;
  skippedUnconfiguredProvider: number;
  skippedWrongTarget: number;
  remoteOpen: number;
  remoteClosed: number;
  remoteClosedOpenFindings: number;
  stateSynced: number;
  commentsPosted: number;
  autoClosed: number;
  failed: number;
  errors: TicketSyncErrorItem[];
  byTenant: Record<string, TicketSyncTenantSummary>;
  skipped?: 'no-configured-provider' | 'no-linked-tickets';
}

/** The same sync is already running in this process. HTTP 409. */
export class TicketSyncBusyError extends TicketError {
  constructor() {
    super('A ticket sync is already running.', 409);
    this.name = 'TicketSyncBusyError';
  }
}

export interface TicketSyncSchedulerConfig {
  intervalMinutes: number;
  tenantId: string | null;
  autoClose: boolean;
  comment: boolean;
  runOnStart: boolean;
}

function readInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}

/** Scheduler settings, or null when TICKET_SYNC_ENABLED is not `true`. */
export function resolveTicketSyncSchedulerConfig(env: TicketEnv = process.env): TicketSyncSchedulerConfig | null {
  if (env.TICKET_SYNC_ENABLED !== 'true') return null;
  return {
    intervalMinutes: readInt(
      env.TICKET_SYNC_INTERVAL_MINUTES,
      DEFAULT_TICKET_SYNC_INTERVAL_MINUTES,
      MIN_TICKET_SYNC_INTERVAL_MINUTES,
      MAX_TICKET_SYNC_INTERVAL_MINUTES,
    ),
    tenantId: env.TICKET_SYNC_TENANT?.trim() || null,
    autoClose: env.TICKET_SYNC_AUTO_CLOSE !== 'false',
    comment: env.TICKET_SYNC_COMMENT !== 'false',
    runOnStart: env.TICKET_SYNC_ON_START !== 'false',
  };
}

/* ── Target resolution ─────────────────────────────────────────────────── */

interface ResolvedTarget {
  provider: SyncableProvider;
  /** Provider-native key: `#42`, `SEC-12` or `ENG-42`. */
  key: string;
  url: string;
  repo?: string;
  number?: number;
  issueKey?: string;
  identifier?: string;
}

interface RemoteTicketState {
  /** Provider status name (`open`/`closed`, Jira status, Linear state name). */
  state: string;
  closed: boolean;
  linearIssueId?: string;
  linearCompletedStateId?: string | null;
  linearTeamId?: string;
}

function findingProvider(finding: TicketSyncFinding): SyncableProvider | 'unsupported' {
  const declared = finding.ticketProvider;
  if (declared === 'github' || declared === 'jira' || declared === 'linear') return declared;
  if (declared === 'other') return 'unsupported';
  if (declared === null || declared === undefined || declared === '') {
    if (!finding.ticketUrl) return 'unsupported';
    const inferred = inferTicketProvider(finding.ticketUrl);
    return inferred === 'other' ? 'unsupported' : inferred;
  }
  return 'unsupported';
}

function githubTarget(finding: TicketSyncFinding, config: GithubConfig): ResolvedTarget | null {
  if (!finding.ticketUrl) return null;
  let url: URL;
  try {
    url = new URL(finding.ticketUrl);
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase();
  if (host !== 'github.com' && host !== 'www.github.com') return null;
  const match = GITHUB_ISSUE_URL_PATTERN.exec(url.pathname);
  if (!match) return null;
  const repo = `${match[1]}/${match[2]}`;
  const number = Number(match[3]);
  if (!GITHUB_REPO_PATTERN.test(repo) || !Number.isSafeInteger(number) || number <= 0) return null;
  // Only poll the repository VulnBoard is configured to manage; a link to a
  // different repository is left alone rather than called with this token.
  if (repo.toLowerCase() !== config.repo.toLowerCase()) return null;
  return { provider: 'github', key: `#${number}`, url: finding.ticketUrl, repo, number };
}

function jiraTarget(finding: TicketSyncFinding, config: JiraConfig): ResolvedTarget | null {
  if (!finding.ticketUrl) return null;
  let url: URL;
  let base: URL;
  try {
    url = new URL(finding.ticketUrl);
    base = new URL(config.baseUrl);
  } catch {
    return null;
  }
  if (url.origin !== base.origin) return null;
  const basePath = base.pathname.replace(/\/+$/, '');
  if (basePath && basePath !== '' && !url.pathname.startsWith(`${basePath}/`)) return null;
  const fromUrl = /\/browse\/([A-Za-z][A-Za-z0-9_]*-\d+)\/?$/.exec(url.pathname);
  const keyFromField = finding.ticketKey && JIRA_KEY_PATTERN.test(finding.ticketKey) ? finding.ticketKey : null;
  const key = fromUrl ? fromUrl[1].toUpperCase() : keyFromField;
  if (!key || !JIRA_KEY_PATTERN.test(key)) return null;
  return { provider: 'jira', key, url: finding.ticketUrl, issueKey: key };
}

function linearTarget(finding: TicketSyncFinding, _config: LinearConfig): ResolvedTarget | null {
  if (!finding.ticketUrl) return null;
  let url: URL;
  try {
    url = new URL(finding.ticketUrl);
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase();
  if (host !== 'linear.app' && !host.endsWith('.linear.app')) return null;
  const fromUrl = /\/issue\/([A-Za-z][A-Za-z0-9_]*-\d+)(?:\/|$)/.exec(url.pathname);
  const keyFromField = finding.ticketKey && LINEAR_IDENTIFIER_PATTERN.test(finding.ticketKey) ? finding.ticketKey : null;
  const identifier = fromUrl ? fromUrl[1].toUpperCase() : keyFromField;
  if (!identifier || !LINEAR_IDENTIFIER_PATTERN.test(identifier)) return null;
  return { provider: 'linear', key: identifier, url: finding.ticketUrl, identifier };
}

/* ── Comment body ──────────────────────────────────────────────────────── */

function singleLine(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

function markdownCell(value: string): string {
  return singleLine(value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

export interface TicketSyncCommentOptions {
  publicUrl?: string;
  now?: Date;
  /** Whether the comment accompanies an automatic close (changes the closing sentence). */
  closing?: boolean;
}

export interface TicketSyncComment {
  body: string;
  truncated: boolean;
}

/**
 * Build the remediation-update comment posted to a ticket. It contains only
 * remediation metadata (no description/evidence payloads) and never includes
 * provider credentials.
 */
export function buildTicketSyncComment(
  finding: TicketSyncFinding,
  options: TicketSyncCommentOptions = {},
): TicketSyncComment {
  const now = options.now ?? new Date();
  const risk = withRisk(finding, now).risk;
  const closing = options.closing ?? true;
  const rawTitle = singleLine(finding.title);
  const title = rawTitle.length > TITLE_LIMIT ? `${rawTitle.slice(0, TITLE_LIMIT - 1)}…` : rawTitle;
  const statusLabel = finding.status.replace(/_/g, ' ');
  const retestLabel = finding.retestStatus.replace(/_/g, ' ');

  const rows: Array<[string, string]> = [
    ['Severity', finding.severity],
    ['Status', finding.status],
    ['Retest', finding.retestStatus],
    ['Priority', risk.priority.label === 'closed' ? 'closed' : `${risk.priority.label} (score ${risk.priority.score})`],
  ];
  if (finding.owner) rows.push(['Owner', finding.owner]);
  if (finding.cve) rows.push(['CVE', finding.cve]);
  rows.push(['Effective due date', `${risk.sla.effectiveDueDate.slice(0, 10)} (${risk.sla.dueSource})`]);
  rows.push(['Finding', options.publicUrl
    ? `[open in VulnBoard](${options.publicUrl}/remediation?finding=${encodeURIComponent(finding.id)})`
    : `\`${finding.id}\``]);

  const lines: string[] = [
    '### VulnBoard remediation update',
    '',
    `Finding **${title}** is now **${statusLabel}** in VulnBoard (retest: ${retestLabel}).`,
    '',
    '| Field | Value |',
    '| --- | --- |',
    ...rows.map(([label, value]) => `| ${label} | ${markdownCell(value)} |`),
    '',
    closing
      ? 'This ticket is being closed automatically because the finding is closed in VulnBoard. Reopen it if remediation still needs work, and update the finding in VulnBoard.'
      : 'The finding is closed in VulnBoard; this ticket is left open for your workflow.',
    '',
    '---',
    '',
    `Sent automatically by VulnBoard ${VULNBOARD_VERSION}.`,
    VULNBOARD_URL ? `VulnBoard: ${VULNBOARD_URL}` : '',
  ];

  let body = `${lines.filter((line) => line !== undefined).join('\n').trim()}\n`;
  let truncated = false;
  if (body.length > COMMENT_LIMIT) {
    truncated = true;
    body = `${body.slice(0, COMMENT_LIMIT - 60).trimEnd()}\n\n_Truncated by VulnBoard._\n`;
  }
  return { body, truncated };
}

/** Closure identity used to make comments/auto-close idempotent per closure. */
export function ticketClosureKey(finding: Pick<TicketSyncFinding, 'status' | 'resolvedAt'>): string {
  if (finding.status === 'resolved' && finding.resolvedAt) return `resolved:${finding.resolvedAt.toISOString()}`;
  return finding.status;
}

/* ── Provider adapters ─────────────────────────────────────────────────── */

interface LoadedConfigs {
  github?: GithubConfig;
  jira?: JiraConfig;
  linear?: LinearConfig;
}

function githubHeaders(config: GithubConfig): Record<string, string> {
  return {
    Authorization: `Bearer ${config.token}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': `VulnBoard/${VULNBOARD_VERSION}`,
  };
}

function jiraHeaders(config: JiraConfig): Record<string, string> {
  const authorization = Buffer.from(`${config.email}:${config.apiToken}`, 'utf8').toString('base64');
  return {
    Authorization: `Basic ${authorization}`,
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };
}

function linearHeaders(config: LinearConfig): Record<string, string> {
  return {
    Authorization: config.apiKey,
    'Content-Type': 'application/json',
  };
}

async function fetchGithubState(
  config: GithubConfig,
  target: ResolvedTarget,
  fetchImpl: FetchLike,
): Promise<RemoteTicketState> {
  const { ok, status, data } = await requestJson(
    'github',
    `https://api.github.com/repos/${target.repo}/issues/${target.number}`,
    { method: 'GET', headers: githubHeaders(config) },
    fetchImpl,
  );
  if (!ok) {
    const detail = extractProviderMessage(data);
    throw new TicketProviderRequestError(
      'github',
      `GitHub rejected the ticket lookup (HTTP ${status})${detail ? `: ${detail}` : '.'}`,
    );
  }
  const record = recordOf(data);
  const state = record?.state;
  if (state !== 'open' && state !== 'closed') {
    throw new TicketProviderRequestError('github', 'GitHub returned an unexpected ticket response (missing state).');
  }
  return { state, closed: state === 'closed' };
}

async function commentGithub(
  config: GithubConfig,
  target: ResolvedTarget,
  body: string,
  fetchImpl: FetchLike,
): Promise<void> {
  const { ok, status, data } = await requestJson(
    'github',
    `https://api.github.com/repos/${target.repo}/issues/${target.number}/comments`,
    { method: 'POST', headers: githubHeaders(config), body: JSON.stringify({ body }) },
    fetchImpl,
  );
  if (!ok) {
    const detail = extractProviderMessage(data);
    throw new TicketProviderRequestError(
      'github',
      `GitHub rejected the ticket comment (HTTP ${status})${detail ? `: ${detail}` : '.'}`,
    );
  }
  const record = recordOf(data);
  if (!record || typeof record.id !== 'number') {
    throw new TicketProviderRequestError('github', 'GitHub returned an unexpected comment response (missing comment id).');
  }
}

async function closeGithub(
  config: GithubConfig,
  target: ResolvedTarget,
  fetchImpl: FetchLike,
): Promise<RemoteTicketState> {
  const { ok, status, data } = await requestJson(
    'github',
    `https://api.github.com/repos/${target.repo}/issues/${target.number}`,
    { method: 'PATCH', headers: githubHeaders(config), body: JSON.stringify({ state: 'closed' }) },
    fetchImpl,
  );
  if (!ok) {
    const detail = extractProviderMessage(data);
    throw new TicketProviderRequestError(
      'github',
      `GitHub rejected closing the ticket (HTTP ${status})${detail ? `: ${detail}` : '.'}`,
    );
  }
  const record = recordOf(data);
  if (record?.state !== 'closed') {
    throw new TicketProviderRequestError('github', 'GitHub returned an unexpected response when closing the ticket.');
  }
  return { state: 'closed', closed: true };
}

async function fetchJiraState(
  config: JiraConfig,
  target: ResolvedTarget,
  fetchImpl: FetchLike,
): Promise<RemoteTicketState> {
  const key = target.issueKey!;
  const { ok, status, data } = await requestJson(
    'jira',
    `${config.baseUrl}/rest/api/2/issue/${encodeURIComponent(key)}?fields=status`,
    { method: 'GET', headers: jiraHeaders(config) },
    fetchImpl,
  );
  if (!ok) {
    const detail = extractProviderMessage(data);
    throw new TicketProviderRequestError(
      'jira',
      `Jira rejected the ticket lookup (HTTP ${status})${detail ? `: ${detail}` : '.'}`,
    );
  }
  const fields = recordOf(recordOf(data)?.fields);
  const statusRecord = recordOf(fields?.status);
  const category = recordOf(statusRecord?.statusCategory);
  const name = statusRecord?.name;
  const categoryKey = category?.key;
  if (typeof name !== 'string' || typeof categoryKey !== 'string') {
    throw new TicketProviderRequestError('jira', 'Jira returned an unexpected ticket response (missing status).');
  }
  return { state: name, closed: categoryKey.toLowerCase() === 'done' };
}

async function commentJira(
  config: JiraConfig,
  target: ResolvedTarget,
  body: string,
  fetchImpl: FetchLike,
): Promise<void> {
  const key = target.issueKey!;
  const { ok, status, data } = await requestJson(
    'jira',
    `${config.baseUrl}/rest/api/2/issue/${encodeURIComponent(key)}/comment`,
    { method: 'POST', headers: jiraHeaders(config), body: JSON.stringify({ body }) },
    fetchImpl,
  );
  if (!ok) {
    const detail = extractProviderMessage(data);
    throw new TicketProviderRequestError(
      'jira',
      `Jira rejected the ticket comment (HTTP ${status})${detail ? `: ${detail}` : '.'}`,
    );
  }
  const record = recordOf(data);
  if (!record || (typeof record.id !== 'string' && typeof record.id !== 'number')) {
    throw new TicketProviderRequestError('jira', 'Jira returned an unexpected comment response (missing comment id).');
  }
}

async function closeJira(
  config: JiraConfig,
  target: ResolvedTarget,
  fetchImpl: FetchLike,
): Promise<RemoteTicketState> {
  const key = target.issueKey!;
  const list = await requestJson(
    'jira',
    `${config.baseUrl}/rest/api/2/issue/${encodeURIComponent(key)}/transitions`,
    { method: 'GET', headers: jiraHeaders(config) },
    fetchImpl,
  );
  if (!list.ok) {
    const detail = extractProviderMessage(list.data);
    throw new TicketProviderRequestError(
      'jira',
      `Jira rejected the ticket transition lookup (HTTP ${list.status})${detail ? `: ${detail}` : '.'}`,
    );
  }
  const transitions = Array.isArray(recordOf(list.data)?.transitions) ? recordOf(list.data)!.transitions as unknown[] : [];
  let transitionId: string | null = null;
  for (const item of transitions) {
    const transition = recordOf(item);
    const to = recordOf(transition?.to);
    const category = recordOf(to?.statusCategory);
    const id = transition?.id;
    if (category?.key === 'done' && (typeof id === 'string' || typeof id === 'number')) {
      transitionId = String(id);
      break;
    }
  }
  if (!transitionId) {
    throw new TicketProviderRequestError('jira', `Jira has no transition to a done status for ${key}.`);
  }
  const moved = await requestJson(
    'jira',
    `${config.baseUrl}/rest/api/2/issue/${encodeURIComponent(key)}/transitions`,
    { method: 'POST', headers: jiraHeaders(config), body: JSON.stringify({ transition: { id: transitionId } }) },
    fetchImpl,
  );
  if (!moved.ok) {
    const detail = extractProviderMessage(moved.data);
    throw new TicketProviderRequestError(
      'jira',
      `Jira rejected closing the ticket (HTTP ${moved.status})${detail ? `: ${detail}` : '.'}`,
    );
  }
  return { state: 'closed', closed: true };
}

const LINEAR_ISSUE_SYNC_QUERY = `query IssueSync($id: String!) {
  issue(id: $id) {
    id
    identifier
    state { name type }
    team { id states { nodes { id name type } } }
  }
}`;

const LINEAR_COMMENT_CREATE_MUTATION = `mutation CommentCreate($input: CommentCreateInput!) {
  commentCreate(input: $input) {
    success
    comment { id }
  }
}`;

const LINEAR_ISSUE_UPDATE_MUTATION = `mutation IssueUpdate($id: String!, $input: IssueUpdateInput!) {
  issueUpdate(id: $id, input: $input) {
    success
    issue { id state { name type } }
  }
}`;

async function linearGraphql(
  config: LinearConfig,
  query: string,
  variables: Record<string, unknown>,
  fetchImpl: FetchLike,
  action: string,
): Promise<Record<string, unknown>> {
  const { ok, status, data } = await requestJson(
    'linear',
    'https://api.linear.app/graphql',
    {
      method: 'POST',
      headers: linearHeaders(config),
      body: JSON.stringify({ query, variables }),
    },
    fetchImpl,
  );
  const message = extractProviderMessage(data);
  if (!ok) {
    throw new TicketProviderRequestError(
      'linear',
      `Linear rejected the ${action} (HTTP ${status})${message ? `: ${message}` : '.'}`,
    );
  }
  const root = recordOf(data);
  if (Array.isArray(root?.errors) && root.errors.length > 0) {
    throw new TicketProviderRequestError('linear', `Linear rejected the ${action}: ${message || 'unknown error'}`);
  }
  return recordOf(root?.data) ?? {};
}

async function fetchLinearState(
  config: LinearConfig,
  target: ResolvedTarget,
  fetchImpl: FetchLike,
): Promise<RemoteTicketState> {
  const data = await linearGraphql(
    config,
    LINEAR_ISSUE_SYNC_QUERY,
    { id: target.identifier },
    fetchImpl,
    'ticket lookup',
  );
  const issue = recordOf(data.issue);
  const state = recordOf(issue?.state);
  const id = issue?.id;
  const name = state?.name;
  const type = state?.type;
  if (typeof id !== 'string' || typeof name !== 'string' || typeof type !== 'string') {
    throw new TicketProviderRequestError('linear', 'Linear returned an unexpected ticket response (missing state).');
  }
  const team = recordOf(issue?.team);
  const teamId = team?.id;
  const states = recordOf(team?.states);
  const nodes = Array.isArray(states?.nodes) ? states.nodes : [];
  let completedStateId: string | null = null;
  for (const node of nodes) {
    const record = recordOf(node);
    if (record?.type === 'completed' && typeof record?.id === 'string') {
      completedStateId = record.id;
      break;
    }
  }
  if (typeof teamId !== 'string') {
    throw new TicketProviderRequestError('linear', 'Linear returned an unexpected ticket response (missing team id).');
  }
  return {
    state: name,
    closed: type === 'completed' || type === 'canceled',
    linearIssueId: id,
    linearCompletedStateId: completedStateId,
    linearTeamId: teamId,
  };
}

async function commentLinear(
  config: LinearConfig,
  remote: RemoteTicketState,
  body: string,
  fetchImpl: FetchLike,
): Promise<void> {
  if (!remote.linearIssueId) {
    throw new TicketProviderRequestError('linear', 'Linear issue id was not available for commenting.');
  }
  const data = await linearGraphql(
    config,
    LINEAR_COMMENT_CREATE_MUTATION,
    { input: { issueId: remote.linearIssueId, body } },
    fetchImpl,
    'ticket comment',
  );
  const result = recordOf(data.commentCreate);
  const comment = recordOf(result?.comment);
  if (result?.success !== true || typeof comment?.id !== 'string') {
    throw new TicketProviderRequestError('linear', 'Linear returned an unexpected comment response.');
  }
}

async function closeLinear(
  config: LinearConfig,
  remote: RemoteTicketState,
  fetchImpl: FetchLike,
): Promise<RemoteTicketState> {
  if (!remote.linearIssueId) {
    throw new TicketProviderRequestError('linear', 'Linear issue id was not available for closing.');
  }
  if (!remote.linearCompletedStateId) {
    throw new TicketProviderRequestError('linear', 'Linear team has no completed workflow state to close the ticket with.');
  }
  const data = await linearGraphql(
    config,
    LINEAR_ISSUE_UPDATE_MUTATION,
    { id: remote.linearIssueId, input: { stateId: remote.linearCompletedStateId } },
    fetchImpl,
    'ticket close',
  );
  const result = recordOf(data.issueUpdate);
  if (result?.success !== true) {
    throw new TicketProviderRequestError('linear', 'Linear returned an unexpected response when closing the ticket.');
  }
  const state = recordOf(recordOf(result.issue)?.state);
  const name = typeof state?.name === 'string' ? state.name : 'closed';
  return { state: name, closed: true };
}

async function fetchRemoteTicketState(
  target: ResolvedTarget,
  configs: LoadedConfigs,
  fetchImpl: FetchLike,
): Promise<RemoteTicketState> {
  if (target.provider === 'github') return fetchGithubState(configs.github!, target, fetchImpl);
  if (target.provider === 'jira') return fetchJiraState(configs.jira!, target, fetchImpl);
  return fetchLinearState(configs.linear!, target, fetchImpl);
}

async function postTicketComment(
  target: ResolvedTarget,
  remote: RemoteTicketState,
  configs: LoadedConfigs,
  body: string,
  fetchImpl: FetchLike,
): Promise<void> {
  if (target.provider === 'github') return commentGithub(configs.github!, target, body, fetchImpl);
  if (target.provider === 'jira') return commentJira(configs.jira!, target, body, fetchImpl);
  return commentLinear(configs.linear!, remote, body, fetchImpl);
}

async function closeRemoteTicket(
  target: ResolvedTarget,
  remote: RemoteTicketState,
  configs: LoadedConfigs,
  fetchImpl: FetchLike,
): Promise<RemoteTicketState> {
  if (target.provider === 'github') return closeGithub(configs.github!, target, fetchImpl);
  if (target.provider === 'jira') return closeJira(configs.jira!, target, fetchImpl);
  return closeLinear(configs.linear!, remote, fetchImpl);
}

/* ── History helpers (idempotency from FindingActivity rows) ───────────── */

interface TicketActivityRow {
  id: string;
  findingId: string;
  action: string;
  metadata: string | null;
  createdAt: Date;
}

interface FindingHistory {
  latestState: { action: 'ticket.synced' | 'ticket.auto_closed'; remoteState: string | null } | null;
  commentedClosures: Set<string>;
  autoClosedClosures: Set<string>;
}

function emptyHistory(): FindingHistory {
  return { latestState: null, commentedClosures: new Set(), autoClosedClosures: new Set() };
}

function parseMetadata(raw: string | null): Record<string, unknown> | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return recordOf(parsed);
  } catch {
    return null;
  }
}

/**
 * Derive per-finding idempotency and last-known-state data from activities.
 * The ordering is decided by timestamps (not row order) and an auto-close wins
 * a timestamp tie with a state sync, so same-millisecond activities on SQLite
 * cannot make a closed ticket look open again.
 */
function buildTicketHistories(activities: TicketActivityRow[]): Map<string, FindingHistory> {
  interface Accumulator {
    latestSynced: { at: number; state: string | null } | null;
    latestAutoClosedAt: number | null;
    commentedClosures: Set<string>;
    autoClosedClosures: Set<string>;
  }
  const accumulators = new Map<string, Accumulator>();
  for (const activity of activities) {
    let accumulator = accumulators.get(activity.findingId);
    if (!accumulator) {
      accumulator = {
        latestSynced: null,
        latestAutoClosedAt: null,
        commentedClosures: new Set(),
        autoClosedClosures: new Set(),
      };
      accumulators.set(activity.findingId, accumulator);
    }
    const metadata = parseMetadata(activity.metadata);
    const closure = typeof metadata?.closure === 'string' ? metadata.closure : null;
    const at = activity.createdAt instanceof Date
      ? activity.createdAt.getTime()
      : new Date(activity.createdAt).getTime();
    if (activity.action === 'ticket.synced') {
      const remote = recordOf(metadata?.remote);
      const state = typeof remote?.state === 'string' ? remote.state : null;
      if (!accumulator.latestSynced || at >= accumulator.latestSynced.at) {
        accumulator.latestSynced = { at, state };
      }
    } else if (activity.action === 'ticket.auto_closed') {
      if (closure) accumulator.autoClosedClosures.add(closure);
      const current = accumulator.latestAutoClosedAt ?? Number.NEGATIVE_INFINITY;
      accumulator.latestAutoClosedAt = Math.max(current, at);
    } else if (activity.action === 'ticket.commented' && closure) {
      accumulator.commentedClosures.add(closure);
    }
  }
  const histories = new Map<string, FindingHistory>();
  for (const [findingId, accumulator] of accumulators) {
    let latestState: FindingHistory['latestState'] = null;
    if (
      accumulator.latestAutoClosedAt !== null
      && (!accumulator.latestSynced || accumulator.latestAutoClosedAt >= accumulator.latestSynced.at)
    ) {
      latestState = { action: 'ticket.auto_closed', remoteState: null };
    } else if (accumulator.latestSynced) {
      latestState = { action: 'ticket.synced', remoteState: accumulator.latestSynced.state };
    }
    histories.set(findingId, {
      latestState,
      commentedClosures: accumulator.commentedClosures,
      autoClosedClosures: accumulator.autoClosedClosures,
    });
  }
  return histories;
}

function stateChangedSince(history: FindingHistory, remote: RemoteTicketState): boolean {
  const latest = history.latestState;
  if (!latest) return true;
  if (latest.action === 'ticket.auto_closed') return !remote.closed;
  return latest.remoteState !== remote.state;
}

/* ── Secret redaction / error reporting ────────────────────────────────── */

function secretValues(env: TicketEnv): string[] {
  const values: string[] = [];
  for (const name of ['GITHUB_TICKET_TOKEN', 'JIRA_API_TOKEN', 'LINEAR_API_KEY'] as const) {
    const value = env[name]?.trim();
    if (value) values.push(value);
  }
  const jiraEmail = env.JIRA_EMAIL?.trim();
  const jiraToken = env.JIRA_API_TOKEN?.trim();
  if (jiraEmail && jiraToken) {
    values.push(Buffer.from(`${jiraEmail}:${jiraToken}`, 'utf8').toString('base64'));
  }
  return values;
}

/** Replace any configured provider secret (or Jira basic-auth blob) in a message. */
export function redactTicketSecrets(message: string, env: TicketEnv = process.env): string {
  let redacted = message;
  for (const value of secretValues(env)) {
    if (value.length >= 4) redacted = redacted.split(value).join('[REDACTED]');
  }
  return redacted;
}

function describeError(error: unknown, env: TicketEnv): string {
  const raw = error instanceof Error ? error.message : 'Unexpected ticket sync error';
  return sanitizeMessage(redactTicketSecrets(raw, env), 300) || 'Unexpected ticket sync error';
}

/* ── Provider configuration loading ────────────────────────────────────── */

function loadProviderConfig(
  provider: SyncableProvider,
  env: TicketEnv,
): { config?: GithubConfig | JiraConfig | LinearConfig; missing?: string[]; error?: string } {
  const missing = ticketProviderMissing(provider, env);
  if (missing.length > 0) return { missing };
  try {
    if (provider === 'github') return { config: readGithubConfig(env) };
    if (provider === 'jira') return { config: readJiraConfig(env) };
    return { config: readLinearConfig(env) };
  } catch (error) {
    if (error instanceof TicketProviderConfigError) return { error: error.message, missing: error.missing };
    throw error;
  }
}

function resolveTarget(provider: SyncableProvider, finding: TicketSyncFinding, configs: LoadedConfigs): ResolvedTarget | null {
  if (provider === 'github' && configs.github) return githubTarget(finding, configs.github);
  if (provider === 'jira' && configs.jira) return jiraTarget(finding, configs.jira);
  if (provider === 'linear' && configs.linear) return linearTarget(finding, configs.linear);
  return null;
}

function emptyTenantSummary(): TicketSyncTenantSummary {
  return { linkedFindings: 0, stateSynced: 0, commentsPosted: 0, autoClosed: 0, failed: 0 };
}

async function writeTicketSyncAudit(
  summary: TicketSyncSummary,
  audit: TicketSyncAuditOptions | undefined,
): Promise<void> {
  const entries = Object.entries(summary.byTenant);
  if (entries.length === 0) {
    if (!summary.tenantId) return;
    entries.push([summary.tenantId, emptyTenantSummary()]);
  }
  for (const [tenantId, counts] of entries) {
    await auditLog(audit?.req, {
      action: 'finding.ticket_sync',
      status: 'succeeded',
      actorSub: audit?.actorSub ?? DEFAULT_ACTOR,
      actorEmail: audit?.actorEmail ?? DEFAULT_ACTOR,
      tenantId,
      metadata: {
        trigger: audit?.trigger ?? 'automation',
        auto_close: summary.autoClose,
        comment: summary.comment,
        linked_findings: summary.linkedFindings,
        state_synced: summary.stateSynced,
        comments_posted: summary.commentsPosted,
        auto_closed: summary.autoClosed,
        failed: summary.failed,
        tenant: counts,
      },
    });
  }
}

/* ── Main sync entry point ─────────────────────────────────────────────── */

/**
 * Poll linked tickets once. Provider failures are isolated per finding so one
 * unreachable ticket does not stop the rest of the run; they are returned in
 * `errors` (sanitized) and counted in `failed`. Overlapping runs in the same
 * process are rejected with HTTP 409.
 */
export async function syncTickets(options: TicketSyncOptions = {}): Promise<TicketSyncSummary> {
  const env = options.env ?? process.env;
  const now = options.now ?? new Date();
  const tenantId = options.tenantId !== undefined
    ? options.tenantId
    : (env.TICKET_SYNC_TENANT?.trim() || null);
  const autoClose = options.autoClose ?? env.TICKET_SYNC_AUTO_CLOSE !== 'false';
  const comment = options.comment ?? env.TICKET_SYNC_COMMENT !== 'false';

  const release = tryAcquireJobLock(SYNC_LOCK);
  if (!release) throw new TicketSyncBusyError();

  try {
    const providers: TicketSyncProviderStatus = {
      configured: [],
      unconfigured: [],
      missing: {},
      configErrors: [],
    };
    const configs: LoadedConfigs = {};
    for (const provider of SYNCABLE_PROVIDERS) {
      const loaded = loadProviderConfig(provider, env);
      if (loaded.config) {
        if (provider === 'github') configs.github = loaded.config as GithubConfig;
        else if (provider === 'jira') configs.jira = loaded.config as JiraConfig;
        else configs.linear = loaded.config as LinearConfig;
        providers.configured.push(provider);
        continue;
      }
      if (loaded.missing && loaded.missing.length > 0) providers.missing[provider] = loaded.missing;
      if (loaded.error) providers.configErrors.push({ provider, message: loaded.error });
      if (options.provider === provider) {
        if (loaded.missing && loaded.missing.length > 0) {
          throw new TicketProviderConfigError(
            `Ticket provider '${provider}' is not configured. Set ${loaded.missing.join(', ')}.`,
            loaded.missing,
          );
        }
        throw new TicketProviderConfigError(loaded.error ?? `Ticket provider '${provider}' is not configured.`);
      }
      providers.unconfigured.push(provider);
    }

    const activeProviders: SyncableProvider[] = options.provider ? [options.provider] : [...providers.configured];
    const baseSummary: TicketSyncSummary = {
      syncedAt: now.toISOString(),
      tenantId,
      autoClose,
      comment,
      providers,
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

    if (activeProviders.length === 0) {
      return { ...baseSummary, skipped: 'no-configured-provider' };
    }

    const where: Prisma.FindingWhereInput = {
      ...(tenantId ? { tenantId } : {}),
      ticketUrl: { not: null },
    };
    const findings = await db.finding.findMany({
      where,
      orderBy: [{ createdAt: 'desc' }, { id: 'asc' }],
    }) as TicketSyncFinding[];
    const candidates = findings.filter((finding) => Boolean(finding.ticketUrl && finding.ticketUrl.trim()));

    const byTenant: Record<string, TicketSyncTenantSummary> = {};
    const tenantSummary = (id: string): TicketSyncTenantSummary => {
      byTenant[id] ??= emptyTenantSummary();
      return byTenant[id];
    };

    const summary: TicketSyncSummary = {
      ...baseSummary,
      findingsScanned: candidates.length,
    };

    if (candidates.length === 0) {
      summary.skipped = 'no-linked-tickets';
      if (tenantId) await writeTicketSyncAudit(summary, options.audit);
      return summary;
    }

    const fetchImpl = options.fetchImpl ?? (globalThis.fetch as unknown as FetchLike | undefined);
    if (typeof fetchImpl !== 'function') {
      throw new TicketProviderConfigError('No fetch implementation is available in this Node.js runtime.');
    }

    const activities = await db.findingActivity.findMany({
      where: {
        findingId: { in: candidates.map((finding) => finding.id) },
        action: { in: ['ticket.synced', 'ticket.commented', 'ticket.auto_closed'] },
      },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    }) as TicketActivityRow[];
    const histories = buildTicketHistories(activities);
    const publicUrl = readPublicUrl(env);

    for (const finding of candidates) {
      const provider = findingProvider(finding);
      if (provider === 'unsupported') {
        summary.skippedUnsupportedProvider += 1;
        continue;
      }
      if (!activeProviders.includes(provider)) {
        summary.skippedUnconfiguredProvider += 1;
        continue;
      }
      const target = resolveTarget(provider, finding, configs);
      if (!target) {
        summary.skippedWrongTarget += 1;
        continue;
      }

      summary.linkedFindings += 1;
      const tenant = tenantSummary(finding.tenantId);
      tenant.linkedFindings += 1;
      const history = histories.get(finding.id) ?? emptyHistory();

      try {
        const remote = await fetchRemoteTicketState(target, configs, fetchImpl);
        // Linear polling is limited to the configured team, matching ticket
        // creation; issues from another team in the same workspace are skipped.
        if (provider === 'linear' && remote.linearTeamId !== configs.linear!.teamId) {
          summary.skippedWrongTarget += 1;
          summary.linkedFindings -= 1;
          tenant.linkedFindings -= 1;
          if (Object.values(tenant).every((value) => value === 0)) delete byTenant[finding.tenantId];
          continue;
        }
        if (remote.closed) summary.remoteClosed += 1;
        else summary.remoteOpen += 1;
        const findingClosed = isFindingClosed(finding.status);
        if (remote.closed && !findingClosed) summary.remoteClosedOpenFindings += 1;

        const closure = ticketClosureKey(finding);
        const ticketMetadata = { provider: target.provider, key: target.key, url: target.url };

        if (stateChangedSince(history, remote)) {
          await db.findingActivity.create({
            data: {
              findingId: finding.id,
              tenantId: finding.tenantId,
              actorId: null,
              actorEmail: options.audit?.actorEmail ?? DEFAULT_ACTOR,
              action: 'ticket.synced',
              note: null,
              metadata: JSON.stringify({
                source: 'ticket-sync',
                ticket: ticketMetadata,
                remote: { state: remote.state, closed: remote.closed },
                previousState: history.latestState
                  ? (history.latestState.action === 'ticket.auto_closed' ? 'closed' : history.latestState.remoteState)
                  : null,
              }),
            },
          });
          summary.stateSynced += 1;
          tenant.stateSynced += 1;
          history.latestState = { action: 'ticket.synced', remoteState: remote.state };
        }

        if (findingClosed && !remote.closed && !history.autoClosedClosures.has(closure)) {
          if (comment && !history.commentedClosures.has(closure)) {
            const built = buildTicketSyncComment(finding, { publicUrl, now, closing: autoClose });
            await postTicketComment(target, remote, configs, built.body, fetchImpl);
            await db.findingActivity.create({
              data: {
                findingId: finding.id,
                tenantId: finding.tenantId,
                actorId: null,
                actorEmail: options.audit?.actorEmail ?? DEFAULT_ACTOR,
                action: 'ticket.commented',
                note: null,
                metadata: JSON.stringify({
                  source: 'ticket-sync',
                  ticket: ticketMetadata,
                  closure,
                  truncated: built.truncated,
                }),
              },
            });
            history.commentedClosures.add(closure);
            summary.commentsPosted += 1;
            tenant.commentsPosted += 1;
          }

          if (autoClose) {
            const closed = await closeRemoteTicket(target, remote, configs, fetchImpl);
            await db.findingActivity.create({
              data: {
                findingId: finding.id,
                tenantId: finding.tenantId,
                actorId: null,
                actorEmail: options.audit?.actorEmail ?? DEFAULT_ACTOR,
                action: 'ticket.auto_closed',
                note: null,
                metadata: JSON.stringify({
                  source: 'ticket-sync',
                  ticket: ticketMetadata,
                  closure,
                  remote: { state: closed.state, closed: true },
                }),
              },
            });
            history.autoClosedClosures.add(closure);
            summary.autoClosed += 1;
            tenant.autoClosed += 1;
          }
        }
      } catch (error) {
        summary.failed += 1;
        tenant.failed += 1;
        if (summary.errors.length < MAX_REPORTED_ERRORS) {
          summary.errors.push({
            findingId: finding.id,
            provider,
            ticketKey: target.key,
            message: describeError(error, env),
          });
        }
      }
    }

    summary.byTenant = byTenant;
    if (Object.keys(byTenant).length > 0) await writeTicketSyncAudit(summary, options.audit);
    return summary;
  } finally {
    release();
  }
}

export interface SchedulerHandle {
  stop(): void;
  runNow(): Promise<void>;
}

export interface TicketSyncSchedulerOptions {
  env?: TicketEnv;
  /** Override the run function (tests); defaults to `syncTickets` with the resolved options. */
  sync?: () => Promise<unknown>;
  logger?: (message: string) => void;
  runOnStart?: boolean;
  intervalMs?: number;
}

/**
 * Start the opt-in in-process ticket poll schedule (`TICKET_SYNC_ENABLED=true`).
 * Runs on startup by default so a restart does not postpone polling by a whole
 * interval; the timer is unref'd and the next poll is scheduled after the
 * previous one finishes.
 */
export function startTicketSyncScheduler(options: TicketSyncSchedulerOptions = {}): SchedulerHandle | null {
  const env = options.env ?? process.env;
  const config = resolveTicketSyncSchedulerConfig(env);
  if (!config) return null;
  const logger = options.logger ?? ((message: string) => console.log(message));
  const intervalMs = options.intervalMs ?? config.intervalMinutes * 60_000;
  const run = options.sync ?? (() => syncTickets({
    env,
    tenantId: config.tenantId,
    autoClose: config.autoClose,
    comment: config.comment,
    audit: { trigger: 'scheduler' },
  }));

  let stopped = false;
  let timer: NodeJS.Timeout | null = null;
  let running = false;

  const execute = async (): Promise<void> => {
    if (stopped || running) return;
    running = true;
    try {
      const summary = await run() as TicketSyncSummary | undefined;
      if (summary) {
        logger(
          `[scheduler] ticket sync: ${summary.stateSynced} state update(s), `
          + `${summary.commentsPosted} comment(s), ${summary.autoClosed} auto-close(s), ${summary.failed} failure(s).`,
        );
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'unknown error';
      logger(`[scheduler] ticket sync failed: ${message}`);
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
