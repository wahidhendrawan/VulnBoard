import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { findingsApi } from '../api';
import type { FindingsQuery } from '../api';
import SeverityBadge from '../components/SeverityBadge';
import type {
  CreateTicketResponse,
  FindingActivity,
  FindingMutationResponse,
  FindingsSummary,
  RemediationFinding,
  RemediationStatus,
  TicketCreationProvider,
  TicketProviderStatus,
} from '../types';

const STATUS_OPTIONS: RemediationStatus[] = [
  'open', 'triaged', 'in_progress', 'resolved', 'accepted', 'false_positive',
];
const SEVERITY_OPTIONS = ['Critical', 'High', 'Medium', 'Low'] as const;

const STATUS_LABELS: Record<string, string> = {
  open: 'Open',
  triaged: 'Triaged',
  in_progress: 'In progress',
  resolved: 'Resolved',
  accepted: 'Accepted',
  false_positive: 'False positive',
};

const RETEST_LABELS: Record<string, string> = {
  not_requested: 'Not requested',
  requested: 'Requested',
  passed: 'Passed',
  failed: 'Failed',
};

const ACTIVITY_LABELS: Record<string, string> = {
  'finding.created': 'Finding created',
  'finding.imported': 'Finding imported',
  'status.changed': 'Status changed',
  'retest.requested': 'Retest requested',
  'retest.passed': 'Retest passed',
  'retest.failed': 'Retest failed',
  'retest.reset': 'Retest reset',
  'risk.updated': 'Risk updated',
  'risk.enriched': 'Threat intel enriched',
  'ticket.linked': 'Ticket linked',
  'ticket.unlinked': 'Ticket unlinked',
  'ticket.created': 'Ticket created',
  'remediation.updated': 'Remediation updated',
};

const PROVIDER_LABELS: Record<string, string> = {
  github: 'GitHub',
  jira: 'Jira',
  linear: 'Linear',
  other: 'Ticket',
};

const EMPTY_FILTERS = { status: '', severity: '', kev: '', overdue: '', sort: 'priority' as const };

function formatDate(value?: string | null): string {
  if (!value) return '—';
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toISOString().slice(0, 10);
}

function formatDateTime(value?: string | null): string {
  if (!value) return '—';
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'string') return value;
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function describeChanges(metadata: unknown): string {
  if (!metadata || typeof metadata !== 'object') return '';
  const changes = (metadata as { changes?: unknown }).changes;
  if (!changes || typeof changes !== 'object') return '';
  return Object.entries(changes as Record<string, { from?: unknown; to?: unknown }>)
    .map(([field, change]) => `${field}: ${formatValue(change?.from)} → ${formatValue(change?.to)}`)
    .join('; ');
}

function errorMessage(error: unknown, fallback: string): string {
  const candidate = error as { response?: { data?: { message?: unknown } }; message?: unknown } | null;
  const serverMessage = candidate?.response?.data?.message;
  if (typeof serverMessage === 'string' && serverMessage.trim()) return serverMessage;
  if (typeof candidate?.message === 'string' && candidate.message.trim()) return candidate.message;
  return fallback;
}

function slaText(sla: RemediationFinding['risk']['sla']): string {
  if (sla.status === 'closed') return 'SLA closed';
  if (sla.status === 'overdue') return `Overdue · ${Math.abs(sla.daysUntilDue)}d`;
  if (sla.status === 'due_soon') return `Due soon · ${sla.daysUntilDue}d`;
  return `On track · ${sla.daysUntilDue}d`;
}

const SLA_COLORS: Record<string, { background: string; color: string }> = {
  overdue: { background: '#fee2e2', color: '#b91c1c' },
  due_soon: { background: '#fef3c7', color: '#92400e' },
  on_track: { background: '#dcfce7', color: '#166534' },
  closed: { background: '#e5e7eb', color: '#374151' },
};

const PRIORITY_COLORS: Record<string, string> = {
  P0: '#b91c1c',
  P1: '#c2410c',
  P2: '#a16207',
  P3: '#15803d',
  closed: '#6b7280',
};

type Flash = { kind: 'error' | 'success'; text: string };

const RemediationPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [items, setItems] = useState<RemediationFinding[]>([]);
  const [summary, setSummary] = useState<FindingsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [engagementFilter, setEngagementFilter] = useState(() => searchParams.get('engagementId') ?? '');
  const [selectedId, setSelectedId] = useState<string | null>(() => searchParams.get('finding'));
  const [detail, setDetail] = useState<RemediationFinding | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [providers, setProviders] = useState<TicketProviderStatus[]>([]);
  const [flash, setFlash] = useState<Flash | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [ticketBusy, setTicketBusy] = useState<TicketCreationProvider | null>(null);
  const [ownerDraft, setOwnerDraft] = useState('');
  const [dueDraft, setDueDraft] = useState('');
  const [statusDraft, setStatusDraft] = useState<RemediationStatus>('open');
  const [noteDraft, setNoteDraft] = useState('');

  const loadQueue = useCallback(async () => {
    setLoading(true);
    setError('');
    const params: FindingsQuery = { sort: filters.sort };
    if (engagementFilter) params.engagementId = engagementFilter;
    if (filters.status) params.status = filters.status as RemediationStatus;
    if (filters.severity) params.severity = filters.severity as FindingsQuery['severity'];
    if (filters.kev) params.kev = filters.kev as 'true' | 'false';
    if (filters.overdue) params.overdue = filters.overdue as 'true' | 'false';
    try {
      const data = await findingsApi.list(params);
      setItems(data.items);
      setSummary(data.summary);
    } catch (caught) {
      setError(errorMessage(caught, 'Could not load the remediation queue.'));
    } finally {
      setLoading(false);
    }
  }, [engagementFilter, filters]);

  useEffect(() => {
    void loadQueue();
  }, [loadQueue]);

  useEffect(() => {
    findingsApi.ticketProviders()
      .then(setProviders)
      .catch(() => setProviders([]));
  }, []);

  const loadDetail = useCallback(async (id: string) => {
    setDetailLoading(true);
    setFlash(null);
    setDetail((current) => (current?.id === id ? current : null));
    try {
      const data = await findingsApi.get(id);
      setDetail(data);
    } catch (caught) {
      setDetail(null);
      setFlash({ kind: 'error', text: errorMessage(caught, 'Could not load the finding detail.') });
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId);
    else setDetail(null);
  }, [selectedId, loadDetail]);

  useEffect(() => {
    if (!detail) return;
    setOwnerDraft(detail.owner ?? '');
    setDueDraft(detail.dueDate ? detail.dueDate.slice(0, 10) : '');
    setStatusDraft(detail.status);
    setNoteDraft(detail.remediationNote ?? '');
    // Re-initialise the form only when a different finding or a newer revision is shown.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [detail?.id, detail?.updatedAt]);

  const configuredProviders = useMemo(() => providers.filter((provider) => provider.configured), [providers]);

  const applyMutation = (response: FindingMutationResponse | CreateTicketResponse): RemediationFinding => {
    const { activity, ...rest } = response as CreateTicketResponse;
    const updated = rest as unknown as RemediationFinding;
    const previousActivities = detail?.activities ?? [];
    const activities: FindingActivity[] = activity
      ? [activity, ...previousActivities.filter((entry) => entry.id !== activity.id)]
      : previousActivities;
    const merged: RemediationFinding = { ...updated, activities };
    setDetail(merged);
    setItems((current) => current.map((item) => (item.id === merged.id ? { ...item, ...updated } : item)));
    void loadQueue();
    return merged;
  };

  const selectFinding = (id: string) => {
    setSelectedId(id);
    setFlash(null);
  };

  const refresh = () => {
    void loadQueue();
    if (selectedId) void loadDetail(selectedId);
  };

  const handleSaveDetails = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!detail) return;
    setFlash(null);
    setBusyAction('save');
    try {
      const response = await findingsApi.update(detail.id, {
        owner: ownerDraft.trim() || null,
        dueDate: dueDraft || null,
        remediationNote: noteDraft.trim() || null,
        status: statusDraft || detail.status,
      });
      applyMutation(response);
      setFlash({ kind: 'success', text: 'Remediation details saved.' });
    } catch (caught) {
      setFlash({ kind: 'error', text: errorMessage(caught, 'Could not save the remediation details.') });
    } finally {
      setBusyAction(null);
    }
  };

  const handleRequestRetest = async () => {
    if (!detail) return;
    setFlash(null);
    setBusyAction('request-retest');
    try {
      const response = await findingsApi.update(detail.id, { retestStatus: 'requested' });
      applyMutation(response);
      setFlash({ kind: 'success', text: 'Retest requested.' });
    } catch (caught) {
      setFlash({ kind: 'error', text: errorMessage(caught, 'Could not request a retest.') });
    } finally {
      setBusyAction(null);
    }
  };

  const handleRetest = async (result: 'passed' | 'failed') => {
    if (!detail) return;
    setFlash(null);
    setBusyAction(`retest-${result}`);
    try {
      const note = noteDraft.trim();
      const response = await findingsApi.retest(detail.id, note ? { result, note } : { result });
      applyMutation(response);
      setFlash({
        kind: 'success',
        text: result === 'passed' ? 'Retest passed; the finding is resolved.' : 'Retest failed; the finding is back in progress.',
      });
    } catch (caught) {
      setFlash({ kind: 'error', text: errorMessage(caught, 'Could not record the retest outcome.') });
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateTicket = async (provider: TicketCreationProvider) => {
    if (!detail) return;
    setFlash(null);
    setTicketBusy(provider);
    try {
      const response = await findingsApi.createTicket(detail.id, provider);
      applyMutation(response);
      setFlash({
        kind: 'success',
        text: `${PROVIDER_LABELS[provider]} issue ${response.ticket.key} created.`,
      });
    } catch (caught) {
      setFlash({ kind: 'error', text: errorMessage(caught, `Could not create a ${PROVIDER_LABELS[provider]} ticket.`) });
    } finally {
      setTicketBusy(null);
    }
  };

  return (
    <div style={page}>
      <div style={queueColumn}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
          <div>
            <h2 style={{ margin: '0 0 4px' }}>Remediation queue</h2>
            <p style={{ margin: 0, fontSize: 13, color: '#6b7280' }}>
              Prioritised findings with SLA status, retests and ticket tracking.
            </p>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" onClick={refresh} style={smallBtn}>Refresh</button>
            <Link to="/" style={{ ...smallBtn, textDecoration: 'none', color: '#111827' }}>Engagements</Link>
          </div>
        </div>

        {summary && (
          <div style={summaryGrid} aria-label="Remediation summary">
            <SummaryCard id="total" label="Total" value={summary.total} />
            <SummaryCard id="open" label="Open" value={summary.open} />
            <SummaryCard id="overdue" label="Overdue" value={summary.overdue} tone="#b91c1c" />
            <SummaryCard id="due-soon" label="Due soon" value={summary.dueSoon} tone="#92400e" />
            <SummaryCard id="kev" label="KEV listed" value={summary.kevListed} tone="#7c3aed" />
          </div>
        )}

        <div style={filterBar}>
          <label style={filterLabel} htmlFor="queue-status-filter">Filter by status
            <select id="queue-status-filter" value={filters.status} onChange={(event) => setFilters((prev) => ({ ...prev, status: event.target.value }))} style={inp}>
              <option value="">All statuses</option>
              {STATUS_OPTIONS.map((status) => <option key={status} value={status}>{STATUS_LABELS[status]}</option>)}
            </select>
          </label>
          <label style={filterLabel} htmlFor="queue-severity-filter">Filter by severity
            <select id="queue-severity-filter" value={filters.severity} onChange={(event) => setFilters((prev) => ({ ...prev, severity: event.target.value }))} style={inp}>
              <option value="">All severities</option>
              {SEVERITY_OPTIONS.map((severity) => <option key={severity} value={severity}>{severity}</option>)}
            </select>
          </label>
          <label style={filterLabel} htmlFor="queue-kev-filter">Filter by KEV
            <select id="queue-kev-filter" value={filters.kev} onChange={(event) => setFilters((prev) => ({ ...prev, kev: event.target.value }))} style={inp}>
              <option value="">KEV or not</option>
              <option value="true">KEV listed</option>
              <option value="false">Not in KEV</option>
            </select>
          </label>
          <label style={filterLabel} htmlFor="queue-overdue-filter">Filter by SLA
            <select id="queue-overdue-filter" value={filters.overdue} onChange={(event) => setFilters((prev) => ({ ...prev, overdue: event.target.value }))} style={inp}>
              <option value="">Any SLA state</option>
              <option value="true">Overdue</option>
              <option value="false">Not overdue</option>
            </select>
          </label>
          <label style={filterLabel} htmlFor="queue-sort">Sort findings
            <select id="queue-sort" value={filters.sort} onChange={(event) => setFilters((prev) => ({ ...prev, sort: event.target.value as typeof prev.sort }))} style={inp}>
              <option value="priority">Priority</option>
              <option value="due">Due date</option>
              <option value="created">Newest</option>
            </select>
          </label>
        </div>

        {engagementFilter && (
          <div style={filterNote}>
            Showing findings for engagement <code>{engagementFilter}</code>
            <button type="button" onClick={() => setEngagementFilter('')} style={linkBtn}>Clear engagement filter</button>
          </div>
        )}

        {error && (
          <div role="alert" style={errorBox}>
            {error}
            <button type="button" onClick={() => void loadQueue()} style={linkBtn}>Retry</button>
          </div>
        )}

        <div aria-label="Findings">
          {loading && items.length === 0 && <p style={muted}>Loading remediation queue…</p>}
          {!loading && !error && items.length === 0 && (
            <p style={muted}>No findings match the current filters. Generate a report or clear the filters to see findings.</p>
          )}
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => selectFinding(item.id)}
              aria-pressed={selectedId === item.id}
              style={{ ...queueRow, ...(selectedId === item.id ? selectedRow : {}) }}
            >
              <span style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                <strong style={{ fontSize: 14, textAlign: 'left' }}>{item.title}</strong>
                <span style={priorityBadge(item.risk.priority.label)}>
                  {item.risk.priority.label === 'closed' ? 'Closed' : item.risk.priority.label}
                </span>
              </span>
              <span style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center', marginTop: 6 }}>
                <SeverityBadge severity={item.severity} />
                <span style={chip}>{STATUS_LABELS[item.status] ?? item.status}</span>
                <span style={{ ...chip, ...(SLA_COLORS[item.risk.sla.status] ?? {}) }}>{slaText(item.risk.sla)}</span>
                {item.risk.kev?.listed && <span style={kevChip}>KEV{item.risk.kev.ransomware ? ' · ransomware' : ''}</span>}
                {item.cve && <span style={chip}>{item.cve}</span>}
                {item.ticketUrl && <span style={ticketChip}>Ticket {item.ticketKey ?? ''}</span>}
              </span>
              <span style={{ display: 'block', fontSize: 12, color: '#6b7280', marginTop: 6, textAlign: 'left' }}>
                {item.engagement ? `${item.engagement.clientName} · ${item.engagement.projectName}` : item.engagementId}
                {item.owner ? ` · Owner: ${item.owner}` : ' · Unassigned'}
                {` · Due ${formatDate(item.risk.sla.effectiveDueDate)}`}
              </span>
            </button>
          ))}
        </div>
      </div>

      <section style={detailColumn} aria-label="Finding detail">
        {!selectedId && (
          <div style={emptyDetail}>
            <h3 style={{ marginTop: 0 }}>Select a finding</h3>
            <p style={{ fontSize: 13, color: '#6b7280', marginBottom: 0 }}>
              Choose a finding from the queue to update its owner and due date, request or record retests,
              create a Jira/Linear/GitHub ticket and review its remediation timeline.
            </p>
          </div>
        )}

        {selectedId && detailLoading && !detail && <p style={muted}>Loading finding…</p>}

        {selectedId && !detailLoading && !detail && !flash && <p style={muted}>Could not load the finding detail.</p>}

        {selectedId && flash && !detail && (
          <div role={flash.kind === 'error' ? 'alert' : 'status'} style={flashStyle(flash.kind)}>{flash.text}</div>
        )}

        {detail && (
          <>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
              <div>
                <h2 style={{ margin: '0 0 6px' }}>{detail.title}</h2>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                  <SeverityBadge severity={detail.severity} />
                  <span style={priorityBadge(detail.risk.priority.label)}>
                    {detail.risk.priority.label === 'closed' ? 'Closed' : detail.risk.priority.label}
                  </span>
                  <span style={chip}>{STATUS_LABELS[detail.status] ?? detail.status}</span>
                  <span style={{ ...chip, ...(SLA_COLORS[detail.risk.sla.status] ?? {}) }}>{slaText(detail.risk.sla)}</span>
                  {detail.cve && <span style={chip}>{detail.cve}</span>}
                  {detail.risk.kev?.listed && <span style={kevChip}>KEV{detail.risk.kev.ransomware ? ' · ransomware' : ''}</span>}
                </div>
              </div>
              <button type="button" onClick={() => { setSelectedId(null); setFlash(null); }} style={smallBtn}>Close</button>
            </div>

            <p style={{ fontSize: 12, color: '#6b7280', margin: '8px 0 4px' }}>
              {detail.engagement ? `${detail.engagement.clientName} · ${detail.engagement.projectName}` : detail.engagementId}
              {` · Created ${formatDate(detail.createdAt)}`}
              {` · Priority score ${detail.risk.priority.score}`}
            </p>

            {flash && (
              <div role={flash.kind === 'error' ? 'alert' : 'status'} style={flashStyle(flash.kind)}>{flash.text}</div>
            )}

            <h3 style={sectionTitle}>Ticket</h3>
            {detail.ticketUrl ? (
              <p style={{ fontSize: 13, margin: '0 0 8px' }}>
                Linked ticket:{' '}
                <a href={detail.ticketUrl} target="_blank" rel="noreferrer noopener" style={{ wordBreak: 'break-all' }}>
                  {PROVIDER_LABELS[detail.ticketProvider ?? 'other'] ?? detail.ticketProvider} {detail.ticketKey ?? detail.ticketUrl}
                </a>
              </p>
            ) : configuredProviders.length > 0 ? (
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
                {configuredProviders.map((provider) => (
                  <button
                    key={provider.provider}
                    type="button"
                    onClick={() => void handleCreateTicket(provider.provider)}
                    disabled={ticketBusy !== null}
                    style={smallBtn}
                  >
                    {ticketBusy === provider.provider ? 'Creating ticket…' : `Create ${PROVIDER_LABELS[provider.provider]} issue`}
                  </button>
                ))}
              </div>
            ) : (
              <p style={{ fontSize: 13, color: '#6b7280', margin: '0 0 8px' }}>
                No ticket provider is configured. Set GitHub, Jira or Linear credentials on the backend to
                create tickets from here.
              </p>
            )}

            <h3 style={sectionTitle}>Remediation details</h3>
            <form onSubmit={handleSaveDetails} style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <label htmlFor="finding-owner" style={labelStyle}>Owner
                <input
                  id="finding-owner"
                  value={ownerDraft}
                  onChange={(event) => setOwnerDraft(event.target.value)}
                  placeholder="appsec@example.test"
                  style={inp}
                />
              </label>
              <label htmlFor="finding-due-date" style={labelStyle}>Due date
                <input
                  id="finding-due-date"
                  type="date"
                  value={dueDraft}
                  onChange={(event) => setDueDraft(event.target.value)}
                  style={inp}
                />
              </label>
              <div style={{ gridColumn: '1 / -1', display: 'flex', flexDirection: 'column', gap: 4 }}>
                <label htmlFor="finding-status" style={labelStyle}>Status</label>
                <select
                  id="finding-status"
                  value={statusDraft}
                  onChange={(event) => setStatusDraft(event.target.value as RemediationStatus)}
                  style={inp}
                >
                  {STATUS_OPTIONS.map((status) => <option key={status} value={status}>{STATUS_LABELS[status]}</option>)}
                </select>
                <span style={hint}>Resolving requires a passed retest; accepted and false positive require a note.</span>
              </div>
              <label htmlFor="finding-note" style={{ ...labelStyle, gridColumn: '1 / -1' }}>Remediation note
                <textarea
                  id="finding-note"
                  rows={3}
                  value={noteDraft}
                  onChange={(event) => setNoteDraft(event.target.value)}
                  placeholder="Context for the remediation or retest."
                  style={{ ...inp, resize: 'vertical' }}
                />
              </label>
              <div style={{ gridColumn: '1 / -1', display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <button type="submit" disabled={busyAction !== null} style={primaryBtn}>
                  {busyAction === 'save' ? 'Saving…' : 'Save details'}
                </button>
                {detail.status !== 'resolved' && (
                  <button type="button" onClick={() => void handleRequestRetest()} disabled={busyAction !== null} style={smallBtn}>
                    {busyAction === 'request-retest' ? 'Requesting…' : 'Request retest'}
                  </button>
                )}
                <button type="button" onClick={() => void handleRetest('passed')} disabled={busyAction !== null} style={smallBtn}>
                  {busyAction === 'retest-passed' ? 'Recording…' : 'Record retest passed'}
                </button>
                <button type="button" onClick={() => void handleRetest('failed')} disabled={busyAction !== null} style={smallBtn}>
                  {busyAction === 'retest-failed' ? 'Recording…' : 'Record retest failed'}
                </button>
              </div>
            </form>
            <p style={{ fontSize: 12, color: '#6b7280', margin: '10px 0 0' }}>
              Retest status: <strong>{RETEST_LABELS[detail.retestStatus] ?? detail.retestStatus}</strong>
              {detail.risk.retest.retestedAt ? ` · last recorded ${formatDateTime(detail.risk.retest.retestedAt)}` : ''}
              {detail.risk.retest.resolvedAt ? ` · resolved ${formatDate(detail.risk.retest.resolvedAt)}` : ''}
            </p>

            {(detail.description || detail.impact || detail.recommendation || detail.evidence) && (
              <details style={{ marginTop: 12 }}>
                <summary style={{ cursor: 'pointer', fontSize: 13, fontWeight: 600 }}>Finding content</summary>
                {detail.description && <p style={{ fontSize: 13 }}><strong>Description:</strong> {detail.description}</p>}
                {detail.impact && <p style={{ fontSize: 13 }}><strong>Impact:</strong> {detail.impact}</p>}
                {detail.recommendation && <p style={{ fontSize: 13 }}><strong>Recommendation:</strong> {detail.recommendation}</p>}
                {detail.evidence && <p style={{ fontSize: 13 }}><strong>Evidence:</strong> {detail.evidence}</p>}
              </details>
            )}

            <h3 style={sectionTitle}>Activity timeline</h3>
            {detail.activities && detail.activities.length > 0 ? (
              <ol aria-label="Activity timeline" style={{ listStyle: 'none', padding: 0, margin: 0 }}>
                {detail.activities.map((activity) => {
                  const changeSummary = describeChanges(activity.metadata);
                  return (
                    <li key={activity.id} style={timelineItem}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                        <strong style={{ fontSize: 13 }}>{ACTIVITY_LABELS[activity.action] ?? activity.action}</strong>
                        <span style={{ fontSize: 11, color: '#6b7280' }}>{formatDateTime(activity.createdAt)}</span>
                      </div>
                      {activity.note && <div style={{ fontSize: 12, marginTop: 2 }}>{activity.note}</div>}
                      {changeSummary && <div style={{ fontSize: 12, color: '#4b5563', marginTop: 2 }}>{changeSummary}</div>}
                      {activity.actorEmail && <div style={{ fontSize: 11, color: '#9ca3af', marginTop: 2 }}>{activity.actorEmail}</div>}
                    </li>
                  );
                })}
              </ol>
            ) : (
              <p style={muted}>No activity recorded yet.</p>
            )}
          </>
        )}
      </section>
    </div>
  );
};

const SummaryCard: React.FC<{ id: string; label: string; value: number; tone?: string }> = ({ id, label, value, tone }) => (
  <div style={summaryCard} data-testid={`summary-${id}`}>
    <div style={{ fontSize: 22, fontWeight: 700, color: tone ?? '#111827' }}>{value}</div>
    <div style={{ fontSize: 12, color: '#6b7280' }}>{label}</div>
  </div>
);

export default RemediationPage;

/* ─── Styles ─── */
const page: React.CSSProperties = { display: 'flex', height: 'calc(100vh - 49px)', overflow: 'hidden' };
const queueColumn: React.CSSProperties = { width: '46%', minWidth: 380, padding: 20, overflowY: 'auto', borderRight: '1px solid #e5e7eb' };
const detailColumn: React.CSSProperties = { flex: 1, padding: 20, overflowY: 'auto' };
const emptyDetail: React.CSSProperties = { border: '1px dashed #d1d5db', borderRadius: 8, padding: 20, background: '#fafafa', marginTop: 20 };
const summaryGrid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(5, minmax(0, 1fr))', gap: 8, margin: '14px 0' };
const summaryCard: React.CSSProperties = { border: '1px solid #e5e7eb', borderRadius: 8, padding: '8px 10px', background: '#fff' };
const filterBar: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8, margin: '10px 0' };
const filterLabel: React.CSSProperties = { display: 'flex', flexDirection: 'column', gap: 3, fontSize: 11, color: '#6b7280', fontWeight: 600 };
const filterNote: React.CSSProperties = { display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', background: '#eff6ff', border: '1px solid #bfdbfe', borderRadius: 6, padding: '6px 10px', fontSize: 12, marginBottom: 10 };
const errorBox: React.CSSProperties = { display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', background: '#fef2f2', border: '1px solid #fecaca', color: '#b91c1c', borderRadius: 6, padding: '8px 10px', fontSize: 13, marginBottom: 10 };
const queueRow: React.CSSProperties = { display: 'block', width: '100%', textAlign: 'left', background: '#fff', border: '1px solid #e5e7eb', borderRadius: 8, padding: '10px 12px', marginBottom: 8, cursor: 'pointer', font: 'inherit', color: '#111827' };
const selectedRow: React.CSSProperties = { borderColor: '#2563eb', boxShadow: '0 0 0 2px rgba(37,99,235,0.15)', background: '#f8fafc' };
const sectionTitle: React.CSSProperties = { fontSize: 13, textTransform: 'uppercase', letterSpacing: '0.04em', color: '#6b7280', margin: '18px 0 8px' };
const labelStyle: React.CSSProperties = { display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12, fontWeight: 600, color: '#374151' };
const hint: React.CSSProperties = { fontSize: 11, color: '#6b7280', fontWeight: 400 };
const inp: React.CSSProperties = { padding: '7px 10px', fontSize: 13, borderRadius: 4, border: '1px solid #d1d5db', fontWeight: 400, color: '#111827', background: '#fff' };
const primaryBtn: React.CSSProperties = { background: '#2563eb', color: '#fff', border: 'none', borderRadius: 4, padding: '6px 12px', cursor: 'pointer', fontWeight: 600, fontSize: 13 };
const smallBtn: React.CSSProperties = { background: '#f1f5f9', border: '1px solid #d1d5db', borderRadius: 4, padding: '5px 10px', cursor: 'pointer', fontSize: 12, color: '#111827' };
const linkBtn: React.CSSProperties = { background: 'none', border: 'none', color: '#2563eb', cursor: 'pointer', fontSize: 12, padding: 0, textDecoration: 'underline' };
const muted: React.CSSProperties = { fontSize: 13, color: '#9ca3af' };
const chip: React.CSSProperties = { fontSize: 11, background: '#f3f4f6', color: '#374151', borderRadius: 10, padding: '2px 8px', whiteSpace: 'nowrap' };
const kevChip: React.CSSProperties = { fontSize: 11, background: '#ede9fe', color: '#6d28d9', borderRadius: 10, padding: '2px 8px', fontWeight: 600, whiteSpace: 'nowrap' };
const ticketChip: React.CSSProperties = { fontSize: 11, background: '#dbeafe', color: '#1d4ed8', borderRadius: 10, padding: '2px 8px', whiteSpace: 'nowrap' };
const timelineItem: React.CSSProperties = { borderLeft: '2px solid #e5e7eb', padding: '0 0 10px 10px', marginBottom: 4 };

function priorityBadge(label: string): React.CSSProperties {
  return {
    background: PRIORITY_COLORS[label] ?? '#6b7280',
    color: '#fff',
    fontSize: 11,
    fontWeight: 700,
    borderRadius: 10,
    padding: '2px 8px',
    whiteSpace: 'nowrap',
  };
}

function flashStyle(kind: 'error' | 'success'): React.CSSProperties {
  const palette = kind === 'error'
    ? { background: '#fef2f2', border: '1px solid #fecaca', color: '#b91c1c' }
    : { background: '#f0fdf4', border: '1px solid #bbf7d0', color: '#166534' };
  return { ...palette, borderRadius: 6, padding: '8px 10px', fontSize: 13, margin: '10px 0' };
}
