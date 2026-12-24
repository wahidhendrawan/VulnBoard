import {
  prepareRemediationUpdate,
  prepareRetestUpdate,
  RemediationValidationError,
  type RemediationFinding,
} from './remediation';

const now = new Date('2026-12-10T12:00:00.000Z');
const createdAt = new Date('2026-12-01T00:00:00.000Z');
const V4_VECTOR = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
const V3_VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';

function makeExisting(overrides: Partial<RemediationFinding> = {}): RemediationFinding {
  return {
    severity: 'High',
    status: 'open',
    retestStatus: 'not_requested',
    owner: null,
    cve: null,
    dueDate: null,
    createdAt,
    updatedAt: null,
    resolvedAt: null,
    retestedAt: null,
    cvssVersion: null,
    cvssScore: null,
    cvssVector: null,
    epssScore: null,
    epssPercentile: null,
    epssUpdatedAt: null,
    kevListed: false,
    kevDueDate: null,
    kevRansomware: false,
    ticketProvider: null,
    ticketKey: null,
    ticketUrl: null,
    remediationNote: null,
    ...overrides,
  };
}

describe('prepareRemediationUpdate — ownership, SLA and tickets', () => {
  it('updates owner, due date and note and records changes', () => {
    const update = prepareRemediationUpdate(makeExisting(), {
      owner: 'appsec@example.test',
      dueDate: new Date('2026-12-20T00:00:00.000Z'),
      remediationNote: 'Fix planned for sprint 42.',
    }, now);

    expect(update.noop).toBe(false);
    expect(update.action).toBe('remediation.updated');
    expect(update.data).toMatchObject({
      owner: 'appsec@example.test',
      dueDate: new Date('2026-12-20T00:00:00.000Z'),
      remediationNote: 'Fix planned for sprint 42.',
    });
    expect(update.changes).toMatchObject({
      owner: { from: null, to: 'appsec@example.test' },
      dueDate: { from: null, to: '2026-12-20T00:00:00.000Z' },
      remediationNote: { from: null, to: 'Fix planned for sprint 42.' },
    });
    expect(update.metadata.changes).toEqual(update.changes);
  });

  it('is a no-op when the patch matches stored values', () => {
    const existing = makeExisting({ owner: 'appsec@example.test', dueDate: new Date('2026-12-20T00:00:00.000Z') });
    const update = prepareRemediationUpdate(existing, {
      owner: 'appsec@example.test',
      dueDate: new Date('2026-12-20T00:00:00.000Z'),
    }, now);

    expect(update.noop).toBe(true);
    expect(update.action).toBeNull();
    expect(update.data).toEqual({});
    expect(update.metadata).toEqual({});
  });

  it('infers the ticket provider from the URL and records a ticket.linked activity', () => {
    expect(prepareRemediationUpdate(makeExisting(), { ticketUrl: 'https://github.com/acme/app/issues/12' }, now).data).toMatchObject({
      ticketProvider: 'github',
      ticketUrl: 'https://github.com/acme/app/issues/12',
    });
    expect(prepareRemediationUpdate(makeExisting(), { ticketUrl: 'https://acme.atlassian.net/browse/SEC-7' }, now).data.ticketProvider).toBe('jira');
    expect(prepareRemediationUpdate(makeExisting(), { ticketProvider: 'jira', ticketKey: 'SEC-7', ticketUrl: 'https://acme.atlassian.net/browse/SEC-7' }, now).data).toMatchObject({
      ticketProvider: 'jira',
      ticketKey: 'SEC-7',
    });
    expect(prepareRemediationUpdate(makeExisting(), { ticketUrl: 'https://linear.app/acme/issue/SEC-9' }, now).data.ticketProvider).toBe('linear');
    expect(prepareRemediationUpdate(makeExisting(), { ticketUrl: 'https://tickets.example.test/1' }, now).data.ticketProvider).toBe('other');
    expect(prepareRemediationUpdate(makeExisting(), { ticketUrl: 'https://evil-atlassian.net/browse/SEC-1' }, now).data.ticketProvider).toBe('other');
    expect(prepareRemediationUpdate(makeExisting(), { ticketUrl: 'https://jira.example.test/browse/SEC-1', ticketProvider: 'jira' }, now).data.ticketProvider).toBe('jira');

    const linked = prepareRemediationUpdate(makeExisting(), { ticketUrl: 'https://github.com/acme/app/issues/12' }, now);
    expect(linked.action).toBe('ticket.linked');
  });

  it('clears provider and key when the ticket URL is removed', () => {
    const existing = makeExisting({
      ticketProvider: 'github',
      ticketKey: 'ACME-12',
      ticketUrl: 'https://github.com/acme/app/issues/12',
    });
    const update = prepareRemediationUpdate(existing, { ticketUrl: null }, now);
    expect(update.data).toMatchObject({ ticketProvider: null, ticketKey: null, ticketUrl: null });
    expect(update.action).toBe('ticket.unlinked');
  });

  it('normalises CVE identifiers to upper case', () => {
    const update = prepareRemediationUpdate(makeExisting(), { cve: 'cve-2026-1234' }, now);
    expect(update.data.cve).toBe('CVE-2026-1234');
    expect(update.action).toBe('risk.updated');
  });
});

describe('prepareRemediationUpdate — status and retest workflow', () => {
  it('requires a passed retest before a finding can be resolved', () => {
    expect(() => prepareRemediationUpdate(makeExisting(), { status: 'resolved' }, now)).toThrow(RemediationValidationError);
    expect(() => prepareRemediationUpdate(makeExisting(), { status: 'resolved' }, now)).toThrow(/passed retest/);
    expect(() => prepareRemediationUpdate(makeExisting(), { status: 'resolved', retestStatus: 'requested' }, now)).toThrow(/passed retest/);
    expect(() => prepareRemediationUpdate(makeExisting(), { status: 'open', retestStatus: 'passed' }, now)).toThrow(/only valid while status is 'resolved'/);
  });

  it('resolves and timestamps when status and retest are supplied together', () => {
    const update = prepareRemediationUpdate(makeExisting({ status: 'in_progress' }), {
      status: 'resolved',
      retestStatus: 'passed',
    }, now);

    expect(update.noop).toBe(false);
    expect(update.action).toBe('status.changed');
    expect(update.data).toEqual({
      status: 'resolved',
      retestStatus: 'passed',
      resolvedAt: now,
      retestedAt: now,
    });
    expect(update.changes).toMatchObject({
      status: { from: 'in_progress', to: 'resolved' },
      retestStatus: { from: 'not_requested', to: 'passed' },
      resolvedAt: { from: null, to: '2026-12-10T12:00:00.000Z' },
      retestedAt: { from: null, to: '2026-12-10T12:00:00.000Z' },
    });
  });

  it('requires a remediation note for accepted and false_positive findings', () => {
    expect(() => prepareRemediationUpdate(makeExisting({ status: 'in_progress' }), { status: 'accepted' }, now)).toThrow(/remediation note is required/);
    expect(() => prepareRemediationUpdate(makeExisting({ status: 'in_progress' }), { status: 'false_positive' }, now)).toThrow(/remediation note is required/);
    expect(() => prepareRemediationUpdate(makeExisting({ status: 'in_progress' }), { status: 'accepted', remediationNote: '  ' }, now)).toThrow();

    const accepted = prepareRemediationUpdate(makeExisting({ status: 'in_progress' }), {
      status: 'accepted',
      remediationNote: 'Risk accepted by the CISO.',
    }, now);
    expect(accepted.data).toMatchObject({ status: 'accepted', remediationNote: 'Risk accepted by the CISO.' });

    const retained = prepareRemediationUpdate(makeExisting({
      status: 'in_progress',
      remediationNote: 'Risk accepted earlier.',
    }), { status: 'accepted' }, now);
    expect(retained.data.status).toBe('accepted');
    expect(retained.data).not.toHaveProperty('remediationNote');
  });

  it('reopening a resolved finding resets the stale retest state', () => {
    const resolved = makeExisting({
      status: 'resolved',
      retestStatus: 'passed',
      resolvedAt: new Date('2026-12-08T10:00:00.000Z'),
      retestedAt: new Date('2026-12-08T09:00:00.000Z'),
    });
    const update = prepareRemediationUpdate(resolved, { status: 'in_progress' }, now);

    expect(update.data).toEqual({
      status: 'in_progress',
      retestStatus: 'not_requested',
      resolvedAt: null,
      retestedAt: null,
    });
    expect(update.metadata.auto_reset_retest).toBe(true);
    expect(update.action).toBe('status.changed');
    expect(update.changes).toMatchObject({
      status: { from: 'resolved', to: 'in_progress' },
      retestStatus: { from: 'passed', to: 'not_requested' },
    });
  });

  it('allows an explicit failed retest when reopening', () => {
    const resolved = makeExisting({
      status: 'resolved',
      retestStatus: 'passed',
      resolvedAt: new Date('2026-12-08T10:00:00.000Z'),
      retestedAt: new Date('2026-12-08T09:00:00.000Z'),
    });
    const update = prepareRemediationUpdate(resolved, { status: 'in_progress', retestStatus: 'failed' }, now);
    expect(update.data).toEqual({
      status: 'in_progress',
      retestStatus: 'failed',
      resolvedAt: null,
      retestedAt: now,
    });
    expect(update.metadata.auto_reset_retest).toBeUndefined();
  });
});

describe('prepareRetestUpdate', () => {
  it('resolves a finding when a retest passes and stores the note', () => {
    const update = prepareRetestUpdate(makeExisting({ status: 'in_progress', retestStatus: 'requested' }), {
      result: 'passed',
      note: 'Verified fixed on staging.',
    }, now);

    expect(update.action).toBe('retest.passed');
    expect(update.noop).toBe(false);
    expect(update.data).toMatchObject({
      status: 'resolved',
      retestStatus: 'passed',
      resolvedAt: now,
      retestedAt: now,
      remediationNote: 'Verified fixed on staging.',
    });
    expect(update.metadata).toMatchObject({ retest: 'passed' });
  });

  it('moves a finding back to in_progress when a retest fails', () => {
    const update = prepareRetestUpdate(makeExisting({
      status: 'resolved',
      retestStatus: 'passed',
      resolvedAt: new Date('2026-12-08T10:00:00.000Z'),
      retestedAt: new Date('2026-12-08T09:00:00.000Z'),
    }), { result: 'failed' }, now);

    expect(update.action).toBe('retest.failed');
    expect(update.data).toMatchObject({
      status: 'in_progress',
      retestStatus: 'failed',
      resolvedAt: null,
      retestedAt: now,
    });
  });

  it('always records a fresh retest timestamp even when the state was already passed', () => {
    const existing = makeExisting({
      status: 'resolved',
      retestStatus: 'passed',
      resolvedAt: new Date('2026-12-08T10:00:00.000Z'),
      retestedAt: new Date('2026-12-08T09:00:00.000Z'),
    });
    const update = prepareRetestUpdate(existing, { result: 'passed' }, now);

    expect(update.noop).toBe(false);
    expect(update.action).toBe('retest.passed');
    expect(update.data).toEqual({ retestedAt: now });
    expect(update.changes.retestedAt).toEqual({
      from: '2026-12-08T09:00:00.000Z',
      to: '2026-12-10T12:00:00.000Z',
    });
  });
});

describe('prepareRemediationUpdate — CVSS', () => {
  it('calculates and stores the CVSS v4.0 base score from a vector', () => {
    const update = prepareRemediationUpdate(makeExisting(), { cvssVersion: '4.0', cvssVector: V4_VECTOR }, now);
    expect(update.action).toBe('risk.updated');
    expect(update.data).toMatchObject({
      cvssVersion: '4.0',
      cvssScore: 9.3,
      cvssVector: V4_VECTOR,
    });
  });

  it('calculates a CVSS v3.1 score and accepts a matching explicit score', () => {
    expect(prepareRemediationUpdate(makeExisting(), { cvssVersion: '3.1', cvssVector: V3_VECTOR }, now).data.cvssScore).toBe(9.8);
    expect(prepareRemediationUpdate(makeExisting(), { cvssVersion: '3.1', cvssVector: V3_VECTOR, cvssScore: 9.8 }, now).data.cvssScore).toBe(9.8);
  });

  it('canonicalises the vector order', () => {
    const update = prepareRemediationUpdate(makeExisting(), {
      cvssVersion: '4.0',
      cvssVector: 'CVSS:4.0/SA:N/SC:N/SI:N/VA:H/VI:H/VC:H/UI:N/PR:N/AT:N/AC:L/AV:N',
    }, now);
    expect(update.data.cvssVector).toBe(V4_VECTOR);
  });

  it('rejects a conflicting score, an invalid vector, a version mismatch and non-base metrics', () => {
    expect(() => prepareRemediationUpdate(makeExisting(), {
      cvssVersion: '4.0',
      cvssVector: V4_VECTOR,
      cvssScore: 7.5,
    }, now)).toThrow(/does not match the CVSS 4\.0 base score 9\.3/);

    expect(() => prepareRemediationUpdate(makeExisting(), {
      cvssVersion: '4.0',
      cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A',
    }, now)).toThrow(/only base metrics/);

    expect(() => prepareRemediationUpdate(makeExisting(), {
      cvssVersion: '3.1',
      cvssVector: V4_VECTOR,
    }, now)).toThrow(/version 4\.0/);

    expect(() => prepareRemediationUpdate(makeExisting(), {
      cvssVersion: '4.0',
      cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N',
    }, now)).toThrow(/Missing mandatory/);
  });

  it('validates consistency between a stored vector and a score-only patch', () => {
    const existing = makeExisting({ cvssVersion: '4.0', cvssScore: 9.3, cvssVector: V4_VECTOR });
    expect(prepareRemediationUpdate(existing, { cvssScore: 9.3 }, now).noop).toBe(true);
    expect(() => prepareRemediationUpdate(existing, { cvssScore: 8.0 }, now)).toThrow(/does not match/);
  });

  it('supports score-only CVSS and rejects incomplete or unversioned input', () => {
    expect(prepareRemediationUpdate(makeExisting(), { cvssVersion: '3.1', cvssScore: 6.1 }, now).data).toEqual({
      cvssVersion: '3.1',
      cvssScore: 6.1,
    });
    expect(() => prepareRemediationUpdate(makeExisting(), { cvssScore: 6.1 }, now)).toThrow(/cvssVersion is required/);
    expect(() => prepareRemediationUpdate(makeExisting(), { cvssVersion: '4.0' }, now)).toThrow(/requires cvssScore or cvssVector/);
    expect(() => prepareRemediationUpdate(makeExisting(), { cvssVector: V4_VECTOR }, now)).toThrow(/cvssVersion is required/);
  });

  it('clears the CVSS assessment with version null or score+vector null', () => {
    const existing = makeExisting({ cvssVersion: '4.0', cvssScore: 9.3, cvssVector: V4_VECTOR });
    expect(prepareRemediationUpdate(existing, { cvssVersion: null }, now).data).toMatchObject({
      cvssVersion: null,
      cvssScore: null,
      cvssVector: null,
    });
    expect(prepareRemediationUpdate(existing, { cvssScore: null, cvssVector: null }, now).data).toMatchObject({
      cvssVersion: null,
      cvssScore: null,
      cvssVector: null,
    });
    const scoreOnly = prepareRemediationUpdate(existing, { cvssVector: null }, now);
    expect(scoreOnly.data).toEqual({ cvssVector: null });
  });
});

describe('prepareRemediationUpdate — EPSS and KEV', () => {
  it('stores EPSS score and percentile with an automatic timestamp', () => {
    const update = prepareRemediationUpdate(makeExisting(), { epssScore: 0.42, epssPercentile: 0.91 }, now);
    expect(update.action).toBe('risk.updated');
    expect(update.data).toMatchObject({ epssScore: 0.42, epssPercentile: 0.91, epssUpdatedAt: now });
  });

  it('honours an explicit EPSS timestamp and clears EPSS when both values are null', () => {
    const explicit = prepareRemediationUpdate(makeExisting(), {
      epssScore: 0.42,
      epssPercentile: 0.91,
      epssUpdatedAt: new Date('2026-12-09T00:00:00.000Z'),
    }, now);
    expect(explicit.data.epssUpdatedAt).toEqual(new Date('2026-12-09T00:00:00.000Z'));

    const existing = makeExisting({
      epssScore: 0.42,
      epssPercentile: 0.91,
      epssUpdatedAt: new Date('2026-12-09T00:00:00.000Z'),
    });
    expect(prepareRemediationUpdate(existing, { epssScore: null, epssPercentile: null }, now).data).toMatchObject({
      epssScore: null,
      epssPercentile: null,
      epssUpdatedAt: null,
    });
    const partial = prepareRemediationUpdate(existing, { epssScore: null }, now);
    expect(partial.data).toEqual({ epssScore: null });
  });

  it('tracks KEV listing, due date and ransomware use', () => {
    const kevDueDate = new Date('2026-12-30T00:00:00.000Z');
    const update = prepareRemediationUpdate(makeExisting(), {
      kevListed: true,
      kevDueDate,
      kevRansomware: true,
    }, now);
    expect(update.data).toMatchObject({ kevListed: true, kevDueDate, kevRansomware: true });
    expect(update.action).toBe('risk.updated');
  });

  it('rejects KEV metadata without kevListed and clears metadata when unlisting', () => {
    expect(() => prepareRemediationUpdate(makeExisting(), { kevDueDate: new Date('2026-12-30T00:00:00.000Z') }, now)).toThrow(/kevDueDate requires kevListed=true/);
    expect(() => prepareRemediationUpdate(makeExisting(), { kevRansomware: true }, now)).toThrow(/kevRansomware requires kevListed=true/);

    const existing = makeExisting({
      kevListed: true,
      kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
      kevRansomware: true,
    });
    expect(prepareRemediationUpdate(existing, { kevListed: false }, now).data).toMatchObject({
      kevListed: false,
      kevDueDate: null,
      kevRansomware: false,
    });
    expect(() => prepareRemediationUpdate(existing, { kevListed: false, kevRansomware: true }, now)).toThrow(/kevRansomware requires kevListed=true/);
  });
});
