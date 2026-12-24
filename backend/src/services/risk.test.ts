import {
  computeFindingRisk,
  normalizeSeverity,
  priorityLabelFor,
  withRisk,
  type RiskFinding,
} from './risk';

const createdAt = new Date('2026-12-01T00:00:00.000Z');
const now = new Date('2026-12-10T00:00:00.000Z');

function makeFinding(overrides: Partial<RiskFinding> = {}): RiskFinding {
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
    ...overrides,
  };
}

describe('remediation priority', () => {
  it('maps severity to the base priority bands', () => {
    expect(computeFindingRisk(makeFinding({ severity: 'Critical' }), now).priority).toMatchObject({
      score: 90,
      label: 'P0',
      factors: { severity: 90, cvss: 0, epss: 0, kev: 0 },
    });
    expect(computeFindingRisk(makeFinding({ severity: 'High' }), now).priority.label).toBe('P1');
    expect(computeFindingRisk(makeFinding({ severity: 'Medium' }), now).priority.label).toBe('P2');
    expect(computeFindingRisk(makeFinding({ severity: 'Low' }), now).priority.label).toBe('P3');
  });

  it('adds CVSS uplift, EPSS probability and KEV bonus explainably', () => {
    const risk = computeFindingRisk(makeFinding({
      severity: 'High',
      cvssVersion: '4.0',
      cvssScore: 9.8,
      cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H',
      epssScore: 0.8,
      epssPercentile: 0.97,
      epssUpdatedAt: new Date('2026-12-09T00:00:00.000Z'),
      kevListed: true,
      kevDueDate: new Date('2026-12-20T00:00:00.000Z'),
      kevRansomware: true,
    }), now);

    // 70 base + (98 - 70) CVSS uplift + 12 EPSS + 25 KEV/ransomware = 135, capped at 100.
    expect(risk.priority).toEqual({
      score: 100,
      label: 'P0',
      factors: { severity: 70, cvss: 28, epss: 12, kev: 25 },
    });
    expect(risk.cvss).toEqual({
      version: '4.0',
      score: 9.8,
      vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H',
      severity: 'critical',
    });
    expect(risk.epss).toEqual({ score: 0.8, percentile: 0.97, updatedAt: '2026-12-09T00:00:00.000Z' });
    expect(risk.kev).toEqual({ listed: true, ransomware: true, dueDate: '2026-12-20T00:00:00.000Z' });
  });

  it('scores closed findings as zero and labels them closed', () => {
    for (const status of ['resolved', 'accepted', 'false_positive']) {
      const risk = computeFindingRisk(makeFinding({ status, severity: 'Critical', kevListed: true }), now);
      expect(risk.open).toBe(false);
      expect(risk.closed).toBe(true);
      expect(risk.priority.score).toBe(0);
      expect(risk.priority.label).toBe('closed');
      expect(risk.sla.status).toBe('closed');
      expect(risk.sla.overdue).toBe(false);
      expect(risk.sla.dueSource).toBe('sla');
    }
  });

  it('exposes helper functions', () => {
    expect(normalizeSeverity('critical')).toBe('Critical');
    expect(normalizeSeverity('HIGH')).toBe('High');
    expect(normalizeSeverity('unknown')).toBeNull();
    expect(priorityLabelFor(85)).toBe('P0');
    expect(priorityLabelFor(84.9)).toBe('P1');
    expect(priorityLabelFor(65)).toBe('P1');
    expect(priorityLabelFor(64.9)).toBe('P2');
    expect(priorityLabelFor(40)).toBe('P2');
    expect(priorityLabelFor(39.9)).toBe('P3');
    expect(withRisk(makeFinding(), now).risk.priority.label).toBe('P1');
  });
});

describe('remediation SLA', () => {
  it('derives the SLA due date from severity and creation time', () => {
    expect(computeFindingRisk(makeFinding({ severity: 'Critical' }), now).sla).toMatchObject({
      status: 'overdue',
      overdue: true,
      effectiveDueDate: '2026-12-08T00:00:00.000Z',
      slaDueDate: '2026-12-08T00:00:00.000Z',
      dueDate: null,
      dueSource: 'sla',
    });
    expect(computeFindingRisk(makeFinding({ severity: 'High' }), now).sla).toMatchObject({
      status: 'on_track',
      overdue: false,
      effectiveDueDate: '2026-12-15T00:00:00.000Z',
      dueSource: 'sla',
      daysUntilDue: 5,
    });
    expect(computeFindingRisk(makeFinding({ severity: 'Medium' }), now).sla.effectiveDueDate).toBe('2026-12-31T00:00:00.000Z');
    expect(computeFindingRisk(makeFinding({ severity: 'Low' }), now).sla.effectiveDueDate).toBe('2027-03-01T00:00:00.000Z');
  });

  it('marks findings due within three days as due soon', () => {
    const risk = computeFindingRisk(makeFinding({ severity: 'High' }), new Date('2026-12-13T00:00:00.000Z'));
    expect(risk.sla.status).toBe('due_soon');
    expect(risk.sla.overdue).toBe(false);
    expect(risk.sla.daysUntilDue).toBe(2);
  });

  it('lets an explicit due date override the SLA and takes the earlier KEV deadline', () => {
    const explicit = computeFindingRisk(makeFinding({
      severity: 'High',
      dueDate: new Date('2026-12-30T00:00:00.000Z'),
    }), now);
    expect(explicit.sla).toMatchObject({
      effectiveDueDate: '2026-12-30T00:00:00.000Z',
      dueDate: '2026-12-30T00:00:00.000Z',
      dueSource: 'explicit',
      status: 'on_track',
    });

    const kevEarlier = computeFindingRisk(makeFinding({
      severity: 'Low',
      kevListed: true,
      kevDueDate: new Date('2026-12-05T00:00:00.000Z'),
    }), now);
    expect(kevEarlier.sla).toMatchObject({
      effectiveDueDate: '2026-12-05T00:00:00.000Z',
      kevDueDate: '2026-12-05T00:00:00.000Z',
      dueSource: 'kev',
      status: 'overdue',
      overdue: true,
    });

    const kevLater = computeFindingRisk(makeFinding({
      severity: 'High',
      kevListed: true,
      kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
    }), now);
    expect(kevLater.sla.effectiveDueDate).toBe('2026-12-15T00:00:00.000Z');
    expect(kevLater.sla.dueSource).toBe('sla');

    const explicitEarlier = computeFindingRisk(makeFinding({
      severity: 'Low',
      dueDate: new Date('2026-12-02T00:00:00.000Z'),
      kevListed: true,
      kevDueDate: new Date('2026-12-20T00:00:00.000Z'),
    }), now);
    expect(explicitEarlier.sla.dueSource).toBe('explicit');
    expect(explicitEarlier.sla.effectiveDueDate).toBe('2026-12-02T00:00:00.000Z');
  });

  it('reports retest timestamps and omits absent risk enrichment blocks', () => {
    const risk = computeFindingRisk(makeFinding({
      status: 'resolved',
      retestStatus: 'passed',
      resolvedAt: new Date('2026-12-08T10:00:00.000Z'),
      retestedAt: new Date('2026-12-08T09:00:00.000Z'),
    }), now);
    expect(risk.retest).toEqual({
      status: 'passed',
      resolvedAt: '2026-12-08T10:00:00.000Z',
      retestedAt: '2026-12-08T09:00:00.000Z',
    });
    expect(risk.cvss).toBeNull();
    expect(risk.epss).toBeNull();
    expect(risk.kev).toBeNull();
  });
});
