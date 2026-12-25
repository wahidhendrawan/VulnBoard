/**
 * Create remediation tickets in Jira, Linear or GitHub from a VulnBoard finding.
 *
 * Provider credentials come from the environment so the API never accepts
 * arbitrary tokens or destination URLs from a request (no SSRF surface). Only
 * fixed, provider-owned endpoints are called. The module performs no network
 * I/O until `createTicket` is invoked, and the HTTP call is isolated behind a
 * small `FetchLike` shape so it can be unit tested without real credentials.
 *
 * Ticket state sync (src/services/ticketSync.ts) reuses the provider
 * configuration and HTTP helpers exported here.
 */
import { VULNBOARD_URL, VULNBOARD_VERSION } from '../version';
import { withRisk, type RiskFinding } from './risk';

export const TICKET_CREATION_PROVIDERS = ['github', 'jira', 'linear'] as const;
export type TicketCreationProvider = (typeof TICKET_CREATION_PROVIDERS)[number];

/** Required environment variables per provider, in documentation order. */
export const TICKET_PROVIDER_ENV_VARS: Record<TicketCreationProvider, readonly string[]> = {
  github: ['GITHUB_TICKET_TOKEN', 'GITHUB_TICKET_REPO'],
  jira: ['JIRA_BASE_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT_KEY'],
  linear: ['LINEAR_API_KEY', 'LINEAR_TEAM_ID'],
};

export type TicketEnv = Record<string, string | undefined>;

export type FetchLike = (
  input: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal },
) => Promise<{ ok: boolean; status: number; text(): Promise<string> }>;

export interface TicketFindingSource extends RiskFinding {
  id: string;
  title: string;
  description?: string | null;
  impact?: string | null;
  recommendation?: string | null;
  evidence?: string | null;
  engagement?: { id: string; clientName: string; projectName: string } | null;
}

export interface TicketPayload {
  title: string;
  body: string;
  /** Whether the rendered body was truncated to stay under provider limits. */
  truncated: boolean;
}

export interface CreateTicketResult {
  provider: TicketCreationProvider;
  /** Provider-native reference: `#12` (GitHub), `SEC-12` (Jira/Linear). */
  key: string;
  url: string;
  title: string;
  /** Whether the rendered body was truncated to stay under provider limits. */
  truncated: boolean;
}

export interface TicketProviderStatus {
  provider: TicketCreationProvider;
  configured: boolean;
  missing: string[];
}

/** Base error carrying the HTTP status the route should return. */
export class TicketError extends Error {
  statusCode: number;

  constructor(message: string, statusCode = 500) {
    super(message);
    this.name = 'TicketError';
    this.statusCode = statusCode;
  }
}

/** Provider credentials are missing (or no provider is usable). HTTP 503. */
export class TicketProviderConfigError extends TicketError {
  missing: string[];

  constructor(message: string, missing: string[] = []) {
    super(message, 503);
    this.name = 'TicketProviderConfigError';
    this.missing = missing;
  }
}

/** The provider was called but rejected the request or returned nonsense. HTTP 502. */
export class TicketProviderRequestError extends TicketError {
  provider: TicketCreationProvider;

  constructor(provider: TicketCreationProvider, message: string) {
    super(message, 502);
    this.name = 'TicketProviderRequestError';
    this.provider = provider;
  }
}

const REQUEST_TIMEOUT_MS = 15_000;
const BODY_LIMIT = 12_000;
const TITLE_LIMIT = 250;
const RESPONSE_TEXT_LIMIT = 200_000;
export const GITHUB_REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
export const JIRA_KEY_PATTERN = /^[A-Z][A-Z0-9_]*-\d+$/;

function envValue(env: TicketEnv, name: string): string | undefined {
  const value = env[name]?.trim();
  return value ? value : undefined;
}

function singleLine(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

function cell(value: string): string {
  // Escape backslashes before pipes so a value cannot break out of a Markdown
  // table cell or be misread as an escape sequence.
  return singleLine(value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

function dateOnly(value: string | null | undefined): string | null {
  if (!value) return null;
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString().slice(0, 10);
}

export function sanitizeMessage(raw: unknown, maxLength = 300): string {
  const text = singleLine(String(raw ?? ''));
  if (!text) return '';
  return text.length > maxLength ? `${text.slice(0, maxLength - 1)}…` : text;
}

/**
 * Missing environment variables for one provider. A provider is configured
 * only when every required variable holds a non-empty value.
 */
export function ticketProviderMissing(provider: TicketCreationProvider, env: TicketEnv = process.env): string[] {
  return TICKET_PROVIDER_ENV_VARS[provider].filter((name) => !envValue(env, name));
}

/** Configuration summary for `GET /api/findings/ticket-providers`. */
export function ticketProviderStatus(env: TicketEnv = process.env): TicketProviderStatus[] {
  return TICKET_CREATION_PROVIDERS.map((provider) => {
    const missing = ticketProviderMissing(provider, env);
    return { provider, configured: missing.length === 0, missing };
  });
}

/**
 * Pick the provider for a create-ticket request:
 *  - an explicit provider must be fully configured;
 *  - otherwise a single configured provider is chosen automatically;
 *  - no configured provider → 503; several → 400 asking for `provider`.
 */
export function resolveTicketProvider(
  requested: TicketCreationProvider | undefined,
  env: TicketEnv = process.env,
): TicketCreationProvider {
  if (requested) {
    const missing = ticketProviderMissing(requested, env);
    if (missing.length > 0) {
      throw new TicketProviderConfigError(
        `Ticket provider '${requested}' is not configured. Set ${missing.join(', ')}.`,
        missing,
      );
    }
    return requested;
  }

  const configured = TICKET_CREATION_PROVIDERS.filter((provider) => ticketProviderMissing(provider, env).length === 0);
  if (configured.length === 1) return configured[0];
  if (configured.length === 0) {
    const required = TICKET_CREATION_PROVIDERS.map(
      (provider) => `${provider} (${TICKET_PROVIDER_ENV_VARS[provider].join(', ')})`,
    ).join('; ');
    throw new TicketProviderConfigError(
      `No ticket provider is configured. Set the credentials for one provider: ${required}.`,
      TICKET_CREATION_PROVIDERS.flatMap((provider) => ticketProviderMissing(provider, env)),
    );
  }
  throw new TicketError(
    `Multiple ticket providers are configured; set "provider" to one of: ${configured.join(', ')}.`,
    400,
  );
}

/** Optional browser base URL used to link the ticket back to the remediation view. */
export function readPublicUrl(env: TicketEnv = process.env): string | undefined {
  const raw = envValue(env, 'VULNBOARD_PUBLIC_URL');
  if (!raw) return undefined;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return undefined;
    return raw.replace(/\/+$/, '');
  } catch {
    return undefined;
  }
}

/**
 * Render the provider-neutral ticket title and Markdown body.
 *
 * The body carries the finding summary and remediation context (priority, SLA,
 * CVSS/EPSS/KEV, owner, engagement) plus impact/recommendation/evidence when
 * present. It is deterministic for a given finding and clock, and is capped so
 * large evidence blobs cannot exceed provider limits.
 */
export function buildTicketPayload(
  finding: TicketFindingSource,
  options: { publicUrl?: string; now?: Date } = {},
): TicketPayload {
  const now = options.now ?? new Date();
  const risk = withRisk(finding, now).risk;

  const rawTitle = singleLine(`[${finding.severity}] ${finding.title}`);
  const title = rawTitle.length > TITLE_LIMIT ? `${rawTitle.slice(0, TITLE_LIMIT - 1)}…` : rawTitle;

  const contextRows: Array<[string, string]> = [
    ['Severity', finding.severity],
    ['Priority', risk.priority.label === 'closed' ? 'closed' : `${risk.priority.label} (score ${risk.priority.score})`],
    ['Status', finding.status],
    ['Retest', finding.retestStatus],
  ];
  if (finding.cve) contextRows.push(['CVE', finding.cve]);
  if (risk.cvss) {
    const vector = risk.cvss.vector ? ` — \`${risk.cvss.vector}\`` : '';
    contextRows.push(['CVSS', `${risk.cvss.score}${risk.cvss.version ? ` (v${risk.cvss.version})` : ''}${vector}`]);
  }
  if (risk.epss) {
    const parts: string[] = [];
    if (risk.epss.score !== null) parts.push(`${(risk.epss.score * 100).toFixed(1)}%`);
    if (risk.epss.percentile !== null) parts.push(`percentile ${(risk.epss.percentile * 100).toFixed(1)}%`);
    if (risk.epss.updatedAt) parts.push(`updated ${dateOnly(risk.epss.updatedAt)}`);
    contextRows.push(['EPSS', parts.join(', ')]);
  }
  if (risk.kev) {
    const parts = [risk.kev.listed ? 'listed' : 'not listed'];
    if (risk.kev.ransomware) parts.push('known ransomware use');
    if (risk.kev.dueDate) parts.push(`due ${dateOnly(risk.kev.dueDate)}`);
    contextRows.push(['CISA KEV', parts.join(', ')]);
  }
  if (finding.owner) contextRows.push(['Owner', finding.owner]);
  contextRows.push([
    'Effective due date',
    `${dateOnly(risk.sla.effectiveDueDate)} (${risk.sla.dueSource}${risk.sla.overdue ? ', overdue' : ''})`,
  ]);
  if (finding.engagement) {
    contextRows.push(['Engagement', `${finding.engagement.clientName} — ${finding.engagement.projectName}`]);
  }

  const sections: string[] = [];
  sections.push('## Summary', '', finding.description?.trim() || 'No description was recorded for this finding.', '');
  sections.push('## Remediation context', '', '| Field | Value |', '| --- | --- |');
  for (const [label, value] of contextRows) {
    sections.push(`| ${label} | ${cell(value)} |`);
  }
  sections.push('');

  const narrative: Array<[string, string | null | undefined]> = [
    ['Impact', finding.impact],
    ['Recommendation', finding.recommendation],
    ['Evidence', finding.evidence],
  ];
  for (const [heading, content] of narrative) {
    if (content && content.trim()) {
      sections.push(`## ${heading}`, '', content.trim(), '');
    }
  }

  const backlink = options.publicUrl
    ? ` ([open in VulnBoard](${options.publicUrl}/remediation?finding=${encodeURIComponent(finding.id)}))`
    : '';
  sections.push(
    '---',
    '',
    `Created by VulnBoard ${VULNBOARD_VERSION} from finding \`${finding.id}\`${backlink}.`,
    VULNBOARD_URL ? `VulnBoard: ${VULNBOARD_URL}` : '',
  );

  let body = `${sections.filter((line) => line !== undefined).join('\n').trim()}\n`;
  let truncated = false;
  if (body.length > BODY_LIMIT) {
    truncated = true;
    body = `${body.slice(0, BODY_LIMIT - 80).trimEnd()}\n\n_Truncated by VulnBoard to stay within comment limits._\n`;
  }
  return { title, body, truncated } as TicketPayload;
}

/* ── Provider configuration ───────────────────────────────────────────── */

export interface GithubConfig {
  token: string;
  repo: string;
}

export interface JiraConfig {
  baseUrl: string;
  email: string;
  apiToken: string;
  projectKey: string;
  issueType: string;
}

export interface LinearConfig {
  apiKey: string;
  teamId: string;
}

export function readGithubConfig(env: TicketEnv): GithubConfig {
  const missing = ticketProviderMissing('github', env);
  if (missing.length > 0) {
    throw new TicketProviderConfigError(`Ticket provider 'github' is not configured. Set ${missing.join(', ')}.`, missing);
  }
  const repo = envValue(env, 'GITHUB_TICKET_REPO')!;
  if (!GITHUB_REPO_PATTERN.test(repo)) {
    throw new TicketProviderConfigError('GITHUB_TICKET_REPO must look like "owner/repo".');
  }
  return { token: envValue(env, 'GITHUB_TICKET_TOKEN')!, repo };
}

export function readJiraConfig(env: TicketEnv): JiraConfig {
  const missing = ticketProviderMissing('jira', env);
  if (missing.length > 0) {
    throw new TicketProviderConfigError(`Ticket provider 'jira' is not configured. Set ${missing.join(', ')}.`, missing);
  }
  const rawBase = envValue(env, 'JIRA_BASE_URL')!;
  let baseUrl: URL;
  try {
    baseUrl = new URL(rawBase);
  } catch {
    throw new TicketProviderConfigError('JIRA_BASE_URL must be a valid URL such as "https://acme.atlassian.net".');
  }
  const allowHttp = envValue(env, 'JIRA_ALLOW_HTTP') === 'true';
  if (baseUrl.protocol !== 'https:' && !(allowHttp && baseUrl.protocol === 'http:')) {
    throw new TicketProviderConfigError(
      'JIRA_BASE_URL must use https:// (set JIRA_ALLOW_HTTP=true only for a trusted self-hosted Jira over http).',
    );
  }
  if (baseUrl.username || baseUrl.password) {
    throw new TicketProviderConfigError('JIRA_BASE_URL must not embed credentials; use JIRA_EMAIL and JIRA_API_TOKEN.');
  }
  const projectKey = envValue(env, 'JIRA_PROJECT_KEY')!;
  if (!/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(projectKey)) {
    throw new TicketProviderConfigError('JIRA_PROJECT_KEY must be a Jira project key such as "SEC".');
  }
  return {
    baseUrl: rawBase.replace(/\/+$/, ''),
    email: envValue(env, 'JIRA_EMAIL')!,
    apiToken: envValue(env, 'JIRA_API_TOKEN')!,
    projectKey,
    issueType: envValue(env, 'JIRA_ISSUE_TYPE') || 'Task',
  };
}

export function readLinearConfig(env: TicketEnv): LinearConfig {
  const missing = ticketProviderMissing('linear', env);
  if (missing.length > 0) {
    throw new TicketProviderConfigError(`Ticket provider 'linear' is not configured. Set ${missing.join(', ')}.`, missing);
  }
  return { apiKey: envValue(env, 'LINEAR_API_KEY')!, teamId: envValue(env, 'LINEAR_TEAM_ID')! };
}

/* ── HTTP helpers ─────────────────────────────────────────────────────── */

export async function requestJson(
  provider: TicketCreationProvider,
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string },
  fetchImpl: FetchLike,
): Promise<{ ok: boolean; status: number; data: unknown }> {
  let response: { ok: boolean; status: number; text(): Promise<string> };
  try {
    response = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  } catch (error) {
    const reason = sanitizeMessage(error instanceof Error ? error.message : 'network error');
    throw new TicketProviderRequestError(provider, `Could not reach ${provider}: ${reason || 'network error'}`);
  }
  let text = '';
  try {
    text = (await response.text()).slice(0, RESPONSE_TEXT_LIMIT);
  } catch {
    text = '';
  }
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  return { ok: response.ok, status: response.status, data };
}

export function recordOf(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

export function extractProviderMessage(data: unknown): string {
  const record = recordOf(data);
  if (!record) return sanitizeMessage(typeof data === 'string' ? data : '');
  if (typeof record.message === 'string') return sanitizeMessage(record.message);
  if (Array.isArray(record.errorMessages) && record.errorMessages.length > 0) {
    return sanitizeMessage(record.errorMessages.join('; '));
  }
  if (Array.isArray(record.errors) && record.errors.length > 0) {
    const messages = record.errors
      .map((item) => (typeof item === 'string' ? item : recordOf(item)?.message))
      .filter((item): item is string => typeof item === 'string' && item.length > 0);
    if (messages.length > 0) return sanitizeMessage(messages.join('; '));
  }
  const errorMap = recordOf(record.errors);
  if (errorMap) {
    const messages = Object.values(errorMap).filter((item): item is string => typeof item === 'string');
    if (messages.length > 0) return sanitizeMessage(messages.join('; '));
  }
  return '';
}

/* ── Provider calls ───────────────────────────────────────────────────── */

async function createGithubIssue(config: GithubConfig, payload: TicketPayload, fetchImpl: FetchLike): Promise<CreateTicketResult> {
  const { ok, status, data } = await requestJson(
    'github',
    `https://api.github.com/repos/${config.repo}/issues`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${config.token}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': `VulnBoard/${VULNBOARD_VERSION}`,
      },
      body: JSON.stringify({ title: payload.title, body: payload.body }),
    },
    fetchImpl,
  );
  if (!ok) {
    const detail = extractProviderMessage(data);
    throw new TicketProviderRequestError(
      'github',
      `GitHub rejected the issue creation (HTTP ${status})${detail ? `: ${detail}` : '.'}`,
    );
  }
  const record = recordOf(data);
  const number = record?.number;
  const url = record?.html_url;
  if (typeof number !== 'number' || !Number.isInteger(number) || typeof url !== 'string' || !url) {
    throw new TicketProviderRequestError('github', 'GitHub returned an unexpected response (missing issue number or URL).');
  }
  return { provider: 'github', key: `#${number}`, url, title: payload.title, truncated: false };
}

async function createJiraIssue(config: JiraConfig, payload: TicketPayload, fetchImpl: FetchLike): Promise<CreateTicketResult> {
  const authorization = Buffer.from(`${config.email}:${config.apiToken}`, 'utf8').toString('base64');
  const { ok, status, data } = await requestJson(
    'jira',
    `${config.baseUrl}/rest/api/2/issue`,
    {
      method: 'POST',
      headers: {
        Authorization: `Basic ${authorization}`,
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        fields: {
          project: { key: config.projectKey },
          summary: payload.title,
          description: payload.body,
          issuetype: { name: config.issueType },
        },
      }),
    },
    fetchImpl,
  );
  if (!ok) {
    const detail = extractProviderMessage(data);
    throw new TicketProviderRequestError(
      'jira',
      `Jira rejected the issue creation (HTTP ${status})${detail ? `: ${detail}` : '.'}`,
    );
  }
  const record = recordOf(data);
  const key = record?.key;
  if (typeof key !== 'string' || !JIRA_KEY_PATTERN.test(key)) {
    throw new TicketProviderRequestError('jira', 'Jira returned an unexpected response (missing issue key).');
  }
  return {
    provider: 'jira',
    key,
    url: `${config.baseUrl}/browse/${encodeURIComponent(key)}`,
    title: payload.title,
    truncated: false,
  };
}

const LINEAR_ISSUE_CREATE_MUTATION = `mutation IssueCreate($input: IssueCreateInput!) {
  issueCreate(input: $input) {
    success
    issue {
      id
      identifier
      url
    }
  }
}`;

async function createLinearIssue(config: LinearConfig, payload: TicketPayload, fetchImpl: FetchLike): Promise<CreateTicketResult> {
  const { ok, status, data } = await requestJson(
    'linear',
    'https://api.linear.app/graphql',
    {
      method: 'POST',
      headers: {
        Authorization: config.apiKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        query: LINEAR_ISSUE_CREATE_MUTATION,
        variables: { input: { teamId: config.teamId, title: payload.title, description: payload.body } },
      }),
    },
    fetchImpl,
  );
  const errorMessage = extractProviderMessage(data);
  if (!ok) {
    throw new TicketProviderRequestError(
      'linear',
      `Linear rejected the issue creation (HTTP ${status})${errorMessage ? `: ${errorMessage}` : '.'}`,
    );
  }
  const root = recordOf(data);
  if (Array.isArray(root?.errors) && root.errors.length > 0) {
    throw new TicketProviderRequestError('linear', `Linear rejected the issue creation: ${errorMessage || 'unknown error'}`);
  }
  const result = recordOf(recordOf(root?.data)?.issueCreate);
  const issue = recordOf(result?.issue);
  const identifier = issue?.identifier;
  const url = issue?.url;
  if (result?.success !== true || typeof identifier !== 'string' || typeof url !== 'string' || !url) {
    throw new TicketProviderRequestError('linear', 'Linear returned an unexpected response (missing issue identifier or URL).');
  }
  return { provider: 'linear', key: identifier, url, title: payload.title, truncated: false };
}

/**
 * Create a ticket for a finding. Throws `TicketError` subclasses carrying the
 * HTTP status and safe, operator-readable messages; tokens are never echoed.
 */
export async function createTicket(
  provider: TicketCreationProvider,
  finding: TicketFindingSource,
  deps: { env?: TicketEnv; fetchImpl?: FetchLike; now?: Date } = {},
): Promise<CreateTicketResult> {
  const env = deps.env ?? process.env;
  const fetchImpl = deps.fetchImpl ?? (globalThis.fetch as unknown as FetchLike | undefined);
  if (typeof fetchImpl !== 'function') {
    throw new TicketError('No fetch implementation is available in this Node.js runtime.', 500);
  }
  const payload = buildTicketPayload(finding, { publicUrl: readPublicUrl(env), now: deps.now });
  let result: CreateTicketResult;
  if (provider === 'github') result = await createGithubIssue(readGithubConfig(env), payload, fetchImpl);
  else if (provider === 'jira') result = await createJiraIssue(readJiraConfig(env), payload, fetchImpl);
  else result = await createLinearIssue(readLinearConfig(env), payload, fetchImpl);
  return { ...result, truncated: payload.truncated };
}
