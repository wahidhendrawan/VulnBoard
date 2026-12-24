import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import RemediationPage from './Remediation';
import { findingsApi } from '../api';
import type { FindingsListResponse, RemediationFinding } from '../types';
import {
  GITHUB_CONFIGURED_PROVIDERS,
  NO_PROVIDERS,
  makeActivity,
  makeFinding,
  makeRisk,
  makeSummary,
} from '../test/remediationFixtures';

vi.mock('../api', () => ({
  findingsApi: {
    list: vi.fn(),
    get: vi.fn(),
    update: vi.fn(),
    retest: vi.fn(),
    ticketProviders: vi.fn(),
    createTicket: vi.fn(),
  },
}));

const api = {
  list: vi.mocked(findingsApi.list),
  get: vi.mocked(findingsApi.get),
  update: vi.mocked(findingsApi.update),
  retest: vi.mocked(findingsApi.retest),
  ticketProviders: vi.mocked(findingsApi.ticketProviders),
  createTicket: vi.mocked(findingsApi.createTicket),
};

function renderPage(initialEntry = '/remediation') {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <Routes>
        <Route path="/remediation" element={<RemediationPage />} />
        <Route path="/" element={<div>Engagements home</div>} />
      </Routes>
    </MemoryRouter>,
  );
}

function queueResponse(items: RemediationFinding[], summary = makeSummary({ total: items.length })): FindingsListResponse {
  return { items, total: items.length, limit: 100, offset: 0, summary };
}

const HIGH_FINDING = makeFinding();
const LOW_FINDING = makeFinding({
  id: 'finding-2',
  title: 'Missing CSP header',
  severity: 'Low',
  status: 'open',
  owner: null,
  cve: null,
  risk: makeRisk({
    priority: { score: 20, label: 'P3', factors: { severity: 20, cvss: 0, epss: 0, kev: 0 } },
    sla: {
      status: 'on_track',
      overdue: false,
      effectiveDueDate: '2027-02-01T00:00:00.000Z',
      slaDueDate: '2027-02-01T00:00:00.000Z',
      daysUntilDue: 40,
    },
  }),
});

beforeEach(() => {
  api.list.mockReset();
  api.get.mockReset();
  api.update.mockReset();
  api.retest.mockReset();
  api.ticketProviders.mockReset();
  api.createTicket.mockReset();
  api.ticketProviders.mockResolvedValue(GITHUB_CONFIGURED_PROVIDERS);
});

describe('RemediationPage — queue', () => {
  it('renders the queue with summary, priorities and SLA badges', async () => {
    api.list.mockResolvedValue(queueResponse(
      [HIGH_FINDING, LOW_FINDING],
      makeSummary({ total: 2, open: 2, overdue: 1, dueSoon: 0, kevListed: 0 }),
    ));

    renderPage();

    expect(await screen.findByText('SQL Injection')).toBeTruthy();
    expect(screen.getByText('Missing CSP header')).toBeTruthy();
    expect(screen.getByTestId('summary-total').textContent).toContain('2');
    expect(screen.getByTestId('summary-open').textContent).toContain('2');
    expect(screen.getByTestId('summary-overdue').textContent).toContain('1');
    expect(screen.getByTestId('summary-kev').textContent).toContain('0');
    expect(api.list).toHaveBeenCalledWith({ sort: 'priority' });

    const rows = screen.getByLabelText('Findings');
    expect(within(rows).getByText('P0')).toBeTruthy();
    expect(within(rows).getByText('P3')).toBeTruthy();
    expect(within(rows).getByText('Overdue · 2d')).toBeTruthy();
    expect(within(rows).getByText('On track · 40d')).toBeTruthy();
    expect(within(rows).getByText(/Owner: appsec@acme\.test/)).toBeTruthy();
    expect(within(rows).getByText(/Unassigned/)).toBeTruthy();
  });

  it('sends filter and sort selections to the API', async () => {
    api.list.mockResolvedValue(queueResponse([HIGH_FINDING], makeSummary()));

    renderPage();
    await screen.findByText('SQL Injection');

    fireEvent.change(screen.getByLabelText('Filter by status'), { target: { value: 'in_progress' } });
    await waitFor(() => expect(api.list).toHaveBeenLastCalledWith({ sort: 'priority', status: 'in_progress' }));

    fireEvent.change(screen.getByLabelText('Filter by severity'), { target: { value: 'High' } });
    await waitFor(() => expect(api.list).toHaveBeenLastCalledWith({
      sort: 'priority', status: 'in_progress', severity: 'High',
    }));

    fireEvent.change(screen.getByLabelText('Filter by KEV'), { target: { value: 'true' } });
    fireEvent.change(screen.getByLabelText('Filter by SLA'), { target: { value: 'true' } });
    fireEvent.change(screen.getByLabelText('Sort findings'), { target: { value: 'due' } });
    await waitFor(() => expect(api.list).toHaveBeenLastCalledWith({
      sort: 'due', status: 'in_progress', severity: 'High', kev: 'true', overdue: 'true',
    }));
  });

  it('loads a finding detail when a queue row is selected', async () => {
    api.list.mockResolvedValue(queueResponse([HIGH_FINDING], makeSummary()));
    api.get.mockResolvedValue(HIGH_FINDING);

    renderPage();

    fireEvent.click(await screen.findByRole('button', { name: /SQL Injection/ }));

    await waitFor(() => expect(api.get).toHaveBeenCalledWith('finding-1'));
    expect(await screen.findByRole('heading', { level: 2, name: 'SQL Injection' })).toBeTruthy();
  });

  it('filters by the engagementId URL parameter and can clear it', async () => {
    api.list.mockResolvedValue(queueResponse([HIGH_FINDING], makeSummary()));

    renderPage('/remediation?engagementId=eng-1');

    expect(await screen.findByText('SQL Injection')).toBeTruthy();
    expect(api.list).toHaveBeenCalledWith({ sort: 'priority', engagementId: 'eng-1' });
    expect(screen.getByText(/Showing findings for engagement/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Clear engagement filter' }));
    await waitFor(() => expect(api.list).toHaveBeenLastCalledWith({ sort: 'priority' }));
  });

  it('shows a queue error and retries on demand', async () => {
    api.list
      .mockRejectedValueOnce({ response: { data: { message: 'Queue unavailable' } } })
      .mockResolvedValueOnce(queueResponse([HIGH_FINDING], makeSummary()));

    renderPage();

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Queue unavailable');
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('SQL Injection')).toBeTruthy();
  });
});

describe('RemediationPage — finding detail', () => {
  it('shows owner, SLA, ticket link and the activity timeline from the URL selection', async () => {
    const detail = makeFinding({
      ticketProvider: 'github',
      ticketKey: '#42',
      ticketUrl: 'https://github.com/acme/portal/issues/42',
      activities: [
        makeActivity({
          id: 'a-ticket',
          action: 'ticket.created',
          note: 'Created from VulnBoard.',
          metadata: { changes: { ticketUrl: { from: null, to: 'https://github.com/acme/portal/issues/42' } } },
          createdAt: '2026-12-23T10:00:00.000Z',
        }),
        makeActivity({ id: 'a-created', action: 'finding.created', createdAt: '2026-12-20T00:00:00.000Z' }),
      ],
    });
    api.list.mockResolvedValue(queueResponse([detail], makeSummary()));
    api.get.mockResolvedValue(detail);

    renderPage('/remediation?finding=finding-1');

    expect(await screen.findByRole('heading', { level: 2, name: 'SQL Injection' })).toBeTruthy();
    expect(api.get).toHaveBeenCalledWith('finding-1');

    const ticketLink = screen.getByRole('link', { name: /GitHub #42/ });
    expect(ticketLink.getAttribute('href')).toBe('https://github.com/acme/portal/issues/42');
    expect((screen.getByLabelText('Owner') as HTMLInputElement).value).toBe('appsec@acme.test');
    expect(screen.getByText('Not requested')).toBeTruthy();

    const timeline = screen.getByRole('list', { name: 'Activity timeline' });
    expect(within(timeline).getByText('Ticket created')).toBeTruthy();
    expect(within(timeline).getByText('Finding created')).toBeTruthy();
    expect(within(timeline).getByText('Created from VulnBoard.')).toBeTruthy();
    expect(within(timeline).getAllByText('analyst@acme.test')).toHaveLength(2);
    expect(within(timeline).getByText(/ticketUrl: — → https:\/\/github\.com\/acme\/portal\/issues\/42/)).toBeTruthy();
  });

  it('saves owner, due date, status and note through PATCH and prepends the new activity', async () => {
    const initial = makeFinding({
      status: 'in_progress',
      owner: 'appsec@acme.test',
      dueDate: '2026-12-31T00:00:00.000Z',
      remediationNote: 'Initial note.',
      activities: [makeActivity()],
    });
    const updated = makeFinding({
      status: 'triaged',
      owner: 'platform@acme.test',
      dueDate: '2027-01-05T00:00:00.000Z',
      remediationNote: 'Escalated to platform team.',
      updatedAt: '2026-12-24T12:00:00.000Z',
      activities: initial.activities,
    });
    api.list.mockResolvedValue(queueResponse([initial], makeSummary()));
    api.get.mockResolvedValue(initial);
    api.update.mockResolvedValue({
      ...updated,
      activity: makeActivity({
        id: 'a-status',
        action: 'status.changed',
        metadata: { changes: { status: { from: 'in_progress', to: 'triaged' } } },
      }),
    });

    renderPage('/remediation?finding=finding-1');
    await screen.findByRole('heading', { level: 2, name: 'SQL Injection' });

    fireEvent.change(screen.getByLabelText('Owner'), { target: { value: 'platform@acme.test' } });
    fireEvent.change(screen.getByLabelText('Due date'), { target: { value: '2027-01-05' } });
    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'triaged' } });
    fireEvent.change(screen.getByLabelText('Remediation note'), { target: { value: 'Escalated to platform team.' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save details' }));

    await waitFor(() => expect(api.update).toHaveBeenCalledWith('finding-1', {
      owner: 'platform@acme.test',
      dueDate: '2027-01-05',
      remediationNote: 'Escalated to platform team.',
      status: 'triaged',
    }));

    const flash = await screen.findByRole('status');
    expect(flash.textContent).toContain('Remediation details saved.');
    const timeline = screen.getByRole('list', { name: 'Activity timeline' });
    await waitFor(() => expect(within(timeline).getByText('Status changed')).toBeTruthy());
    expect(within(timeline).getByText(/status: in_progress → triaged/)).toBeTruthy();
    await waitFor(() => expect((screen.getByLabelText('Status') as HTMLSelectElement).value).toBe('triaged'));
  });

  it('records a passed retest with the draft note and updates the lifecycle', async () => {
    const initial = makeFinding({ status: 'in_progress', retestStatus: 'not_requested', activities: [makeActivity()] });
    const resolved = makeFinding({
      status: 'resolved',
      retestStatus: 'passed',
      remediationNote: 'Verified on staging.',
      resolvedAt: '2026-12-24T12:00:00.000Z',
      retestedAt: '2026-12-24T12:00:00.000Z',
      updatedAt: '2026-12-24T12:00:00.000Z',
      activities: initial.activities,
      risk: makeRisk({
        open: false,
        closed: true,
        priority: { score: 0, label: 'closed', factors: { severity: 70, cvss: 0, epss: 0, kev: 0 } },
        sla: { status: 'closed', overdue: false, daysUntilDue: 0 },
        retest: { status: 'passed', retestedAt: '2026-12-24T12:00:00.000Z', resolvedAt: '2026-12-24T12:00:00.000Z' },
      }),
    });
    api.list.mockResolvedValue(queueResponse([initial], makeSummary()));
    api.get.mockResolvedValue(initial);
    api.retest.mockResolvedValue({
      ...resolved,
      activity: makeActivity({ id: 'a-retest', action: 'retest.passed', note: 'Verified on staging.' }),
    });

    renderPage('/remediation?finding=finding-1');
    await screen.findByRole('heading', { level: 2, name: 'SQL Injection' });

    fireEvent.change(screen.getByLabelText('Remediation note'), { target: { value: 'Verified on staging.' } });
    fireEvent.click(screen.getByRole('button', { name: 'Record retest passed' }));

    await waitFor(() => expect(api.retest).toHaveBeenCalledWith('finding-1', {
      result: 'passed',
      note: 'Verified on staging.',
    }));

    const flash = await screen.findByRole('status');
    expect(flash.textContent).toContain('Retest passed; the finding is resolved.');
    await waitFor(() => expect((screen.getByLabelText('Status') as HTMLSelectElement).value).toBe('resolved'));
    expect(screen.getByText('Passed')).toBeTruthy();
    const timeline = screen.getByRole('list', { name: 'Activity timeline' });
    expect(within(timeline).getByText('Retest passed')).toBeTruthy();
  });

  it('requests a retest without sending a note', async () => {
    const initial = makeFinding({ retestStatus: 'not_requested' });
    const requested = makeFinding({ retestStatus: 'requested', updatedAt: '2026-12-24T12:00:00.000Z' });
    api.list.mockResolvedValue(queueResponse([initial], makeSummary()));
    api.get.mockResolvedValue(initial);
    api.update.mockResolvedValue({
      ...requested,
      activity: makeActivity({ id: 'a-request', action: 'retest.requested' }),
    });

    renderPage('/remediation?finding=finding-1');
    await screen.findByRole('heading', { level: 2, name: 'SQL Injection' });

    fireEvent.click(screen.getByRole('button', { name: 'Request retest' }));

    await waitFor(() => expect(api.update).toHaveBeenCalledWith('finding-1', { retestStatus: 'requested' }));
    expect((await screen.findByRole('status')).textContent).toContain('Retest requested.');
    await waitFor(() => expect(screen.getByText('Requested')).toBeTruthy());
  });

  it('surfaces workflow validation errors from the API', async () => {
    const initial = makeFinding({ status: 'in_progress', remediationNote: null });
    api.list.mockResolvedValue(queueResponse([initial], makeSummary()));
    api.get.mockResolvedValue(initial);
    api.update.mockRejectedValue({ response: { data: { message: "A remediation note is required when status is 'accepted'." } } });

    renderPage('/remediation?finding=finding-1');
    await screen.findByRole('heading', { level: 2, name: 'SQL Injection' });

    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'accepted' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save details' }));

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain("A remediation note is required when status is 'accepted'.");
    expect((screen.getByLabelText('Status') as HTMLSelectElement).value).toBe('accepted');
  });
});

describe('RemediationPage — ticket creation', () => {
  it('creates a GitHub issue with the configured provider and shows the link', async () => {
    const initial = makeFinding({ ticketProvider: null, ticketKey: null, ticketUrl: null });
    const linked = makeFinding({
      ticketProvider: 'github',
      ticketKey: '#42',
      ticketUrl: 'https://github.com/acme/portal/issues/42',
      updatedAt: '2026-12-24T12:00:00.000Z',
    });
    api.list.mockResolvedValue(queueResponse([initial], makeSummary()));
    api.get.mockResolvedValue(initial);
    api.createTicket.mockResolvedValue({
      ...linked,
      ticket: {
        provider: 'github',
        key: '#42',
        url: 'https://github.com/acme/portal/issues/42',
        title: '[High] SQL Injection',
        truncated: false,
      },
      activity: makeActivity({ id: 'a-ticket', action: 'ticket.created' }),
    });

    renderPage('/remediation?finding=finding-1');
    await screen.findByRole('heading', { level: 2, name: 'SQL Injection' });

    expect(screen.getByRole('button', { name: 'Create GitHub issue' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Create Jira issue/ })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Create GitHub issue' }));

    await waitFor(() => expect(api.createTicket).toHaveBeenCalledWith('finding-1', 'github'));
    const link = await screen.findByRole('link', { name: /GitHub #42/ });
    expect(link.getAttribute('href')).toBe('https://github.com/acme/portal/issues/42');
    expect((await screen.findByRole('status')).textContent).toContain('GitHub issue #42 created.');
    const timeline = screen.getByRole('list', { name: 'Activity timeline' });
    expect(within(timeline).getByText('Ticket created')).toBeTruthy();
  });

  it('shows the provider error and keeps the finding unlinked when creation fails', async () => {
    const initial = makeFinding({ ticketProvider: null, ticketKey: null, ticketUrl: null });
    api.list.mockResolvedValue(queueResponse([initial], makeSummary()));
    api.get.mockResolvedValue(initial);
    api.createTicket.mockRejectedValue({
      response: { data: { message: 'GitHub rejected the issue creation (HTTP 403): Bad credentials' } },
    });

    renderPage('/remediation?finding=finding-1');
    await screen.findByRole('heading', { level: 2, name: 'SQL Injection' });

    fireEvent.click(screen.getByRole('button', { name: 'Create GitHub issue' }));

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('GitHub rejected the issue creation (HTTP 403): Bad credentials');
    expect(screen.queryByRole('link', { name: /GitHub #42/ })).toBeNull();
    expect(screen.getByRole('button', { name: 'Create GitHub issue' })).toBeTruthy();
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('explains how to enable tickets when no provider is configured', async () => {
    api.ticketProviders.mockResolvedValue(NO_PROVIDERS);
    const finding = makeFinding({ ticketProvider: null, ticketKey: null, ticketUrl: null });
    api.list.mockResolvedValue(queueResponse([finding], makeSummary()));
    api.get.mockResolvedValue(finding);

    renderPage('/remediation?finding=finding-1');
    await screen.findByRole('heading', { level: 2, name: 'SQL Injection' });

    expect(screen.getByText(/No ticket provider is configured/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Create .* issue/ })).toBeNull();
  });
});
