import crypto from 'crypto';
import {
  buildSecurityFindingsBundle,
  SecurityFindingsExportError,
  type ExportEngagement,
  type ExportFinding,
} from './securityFindingsExport';
import { validateSecurityFindingsBundle } from '../../test/helpers/securityFindings';

const engagement: ExportEngagement = {
  id: 'eng-1',
  clientName: 'Acme Corp',
  projectName: 'Customer Portal',
  scope: 'https://portal.acme.example',
  testingType: 'Black Box',
  methodology: 'OWASP WSTG',
  frameworkId: 'owasp_top10_2021',
  templateId: 'owasp_technical_en',
  language: 'en',
  createdAt: new Date('2026-12-01T08:00:00.000Z'),
};

function makeFinding(overrides: Partial<ExportFinding> = {}): ExportFinding {
  return {
    id: 'finding-1',
    engagementId: 'eng-1',
    title: 'SQL Injection in login',
    severity: 'Critical',
    controlId: 'A03',
    description: 'The username parameter is concatenated into a SQL query.',
    impact: 'An attacker can read or modify any data in the portal database.',
    evidence: 'POST /login username=admin\' OR 1=1-- returned 500 with SQL error.',
    recommendation: 'Use parameterized queries and validate input on the server.',
    cve: 'CVE-2026-12345',
    status: 'in_progress',
    retestStatus: 'requested',
    owner: 'appsec@acme.example',
    dueDate: new Date('2026-12-15T00:00:00.000Z'),
    remediationNote: 'Fix merged, retest scheduled for Friday.',
    ticketProvider: 'github',
    ticketKey: 'ACME-42',
    ticketUrl: 'https://github.com/acme/portal/issues/42',
    cvssVersion: '4.0',
    cvssScore: 9.3,
    cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    epssScore: 0.42,
    epssPercentile: 0.91,
    epssUpdatedAt: new Date('2026-12-23T00:00:00.000Z'),
    kevListed: true,
    kevDueDate: new Date('2026-12-30T00:00:00.000Z'),
    kevRansomware: false,
    resolvedAt: null,
    retestedAt: null,
    createdAt: new Date('2026-12-05T09:30:00.000Z'),
    updatedAt: new Date('2026-12-20T11:00:00.000Z'),
    ...overrides,
  };
}

const generatedAt = new Date('2026-12-24T10:00:00.000Z');

describe('security-findings v0.1 bundle export', () => {
  it('builds a bundle that validates against the shared v0.1 schemas and invariants', () => {
    const findings = [
      makeFinding(),
      makeFinding({
        id: 'finding-2',
        title: 'Reflected XSS in search',
        severity: 'Medium',
        controlId: 'A03',
        description: null,
        impact: null,
        evidence: null,
        recommendation: null,
        cve: null,
        status: 'open',
        retestStatus: 'not_requested',
        owner: null,
        dueDate: null,
        remediationNote: null,
        ticketProvider: null,
        ticketKey: null,
        ticketUrl: null,
        cvssVersion: '3.1',
        cvssScore: 6.1,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
        epssScore: null,
        epssPercentile: null,
        epssUpdatedAt: null,
        kevListed: false,
        kevDueDate: null,
        kevRansomware: false,
      }),
      makeFinding({
        id: 'finding-3',
        title: 'Missing security headers',
        severity: 'Low',
        controlId: null,
        description: 'CSP and HSTS headers are missing.',
        evidence: 'GET / -> no content-security-policy header',
        recommendation: 'Add CSP and HSTS at the proxy.',
        cve: null,
        status: 'resolved',
        retestStatus: 'passed',
        owner: 'platform@acme.example',
        dueDate: null,
        remediationNote: 'Deployed in release 2026.12.',
        ticketProvider: null,
        ticketKey: null,
        ticketUrl: null,
        cvssVersion: null,
        cvssScore: null,
        cvssVector: null,
        epssScore: null,
        epssPercentile: null,
        epssUpdatedAt: null,
        kevListed: false,
        kevDueDate: null,
        kevRansomware: false,
        resolvedAt: new Date('2026-12-18T12:00:00.000Z'),
        retestedAt: new Date('2026-12-19T09:00:00.000Z'),
      }),
    ];

    const bundle = buildSecurityFindingsBundle({ engagement, findings, generatedAt });
    expect(validateSecurityFindingsBundle(bundle)).toEqual([]);

    expect(bundle.schema_version).toBe('0.1');
    expect(bundle.generated_at).toBe('2026-12-24T10:00:00.000Z');
    expect(bundle.source).toMatchObject({
      tool: 'VulnBoard',
      url: 'https://github.com/wahidhendrawan/VulnBoard',
    });
    expect(bundle.summary).toEqual({
      total: 3,
      by_status: { open: 1, triaged: 0, in_progress: 1, resolved: 1, accepted: 0, false_positive: 0 },
      by_severity: { info: 0, low: 1, medium: 1, high: 0, critical: 1 },
    });
    expect(bundle.findings).toHaveLength(3);
    expect(bundle.evidence).toHaveLength(3);
    expect(bundle.attributes?.engagement).toMatchObject({
      id: 'eng-1',
      client_name: 'Acme Corp',
      project_name: 'Customer Portal',
      framework_id: 'owasp_top10_2021',
    });
  });

  it('maps findings, evidence, identifiers, remediation and risk state', () => {
    const bundle = buildSecurityFindingsBundle({ engagement, findings: [makeFinding()], generatedAt });
    const finding = bundle.findings[0];
    const evidence = bundle.evidence[0];

    expect(finding).toMatchObject({
      schema_version: '0.1',
      id: 'vulnboard:eng-1:finding-1',
      severity: 'critical',
      status: 'in_progress',
      category: 'vulnerability',
      created_at: '2026-12-05T09:30:00.000Z',
      updated_at: '2026-12-20T11:00:00.000Z',
      title: 'SQL Injection in login',
      description: 'The username parameter is concatenated into a SQL query.',
      remediation: 'Use parameterized queries and validate input on the server.',
      asset: { type: 'web_application', id: 'https://portal.acme.example', name: 'Customer Portal' },
      identifiers: { cve: ['CVE-2026-12345'], control_id: 'A03' },
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2026-12345'],
      evidence: [evidence.id],
    });
    expect(finding.attributes).toMatchObject({
      vulnboard_finding_id: 'finding-1',
      engagement_id: 'eng-1',
      status: 'in_progress',
      retest_status: 'requested',
      owner: 'appsec@acme.example',
      due_date: '2026-12-15T00:00:00.000Z',
      remediation_note: 'Fix merged, retest scheduled for Friday.',
      impact: 'An attacker can read or modify any data in the portal database.',
      ticket: {
        provider: 'github',
        key: 'ACME-42',
        url: 'https://github.com/acme/portal/issues/42',
      },
      cvss: { version: '4.0', score: 9.3, vector: expect.stringContaining('CVSS:4.0/'), severity: 'critical' },
      epss: { score: 0.42, percentile: 0.91, updated_at: '2026-12-23T00:00:00.000Z' },
      kev: { listed: true, ransomware: false, due_date: '2026-12-30T00:00:00.000Z' },
    });

    expect(evidence).toMatchObject({
      schema_version: '0.1',
      finding_id: 'vulnboard:eng-1:finding-1',
      kind: 'other',
      source_tool: 'VulnBoard',
      collected_at: '2026-12-05T09:30:00.000Z',
      asset: { type: 'web_application', id: 'https://portal.acme.example', name: 'Customer Portal' },
      reference: 'vulnboard://engagements/eng-1/findings/finding-1',
    });
    expect(evidence.content).toBe('POST /login username=admin\' OR 1=1-- returned 500 with SQL error.');
    expect(evidence.hash).toBe(`sha256:${crypto.createHash('sha256').update(evidence.content!, 'utf8').digest('hex')}`);
    expect(evidence.size_bytes).toBe(Buffer.byteLength(evidence.content!, 'utf8'));
  });

  it('emits a reference evidence record when a finding has no raw evidence', () => {
    const bundle = buildSecurityFindingsBundle({
      engagement,
      findings: [makeFinding({ id: 'finding-no-evidence', evidence: '   ', cve: null, controlId: null })],
      generatedAt,
    });

    expect(validateSecurityFindingsBundle(bundle)).toEqual([]);
    const finding = bundle.findings[0];
    const evidence = bundle.evidence[0];
    expect(finding.identifiers).toBeUndefined();
    expect(finding.references).toBeUndefined();
    expect(evidence.kind).toBe('reference');
    expect(evidence).not.toHaveProperty('content');
    expect(evidence).not.toHaveProperty('hash');
    expect(evidence).not.toHaveProperty('size_bytes');
    expect(evidence.summary).toContain('No raw evidence attached');
    expect(finding.evidence).toEqual([evidence.id]);
  });

  it('uses stable, unique shared IDs across repeated exports', () => {
    const findings = [makeFinding(), makeFinding({ id: 'finding-2', title: 'Second issue', cve: null })];
    const first = buildSecurityFindingsBundle({ engagement, findings, generatedAt });
    const second = buildSecurityFindingsBundle({ engagement, findings, generatedAt });

    expect(first).toEqual(second);
    expect(new Set(first.findings.map((finding) => finding.id)).size).toBe(2);
    expect(new Set(first.evidence.map((evidence) => evidence.id)).size).toBe(2);
    expect(first.findings[0].id).toBe('vulnboard:eng-1:finding-1');
  });

  it('maps accepted and false-positive remediation state into attributes while keeping the shared status', () => {
    const accepted = makeFinding({ id: 'finding-accepted', status: 'accepted', retestStatus: 'not_requested', remediationNote: 'Risk accepted by CISO.' });
    const falsePositive = makeFinding({ id: 'finding-fp', status: 'false_positive', retestStatus: 'not_requested', remediationNote: 'Not reachable from the internet.' });
    const bundle = buildSecurityFindingsBundle({ engagement, findings: [accepted, falsePositive], generatedAt });

    expect(validateSecurityFindingsBundle(bundle)).toEqual([]);
    expect(bundle.findings.map((finding) => finding.status)).toEqual(['accepted', 'false_positive']);
    expect(bundle.findings[0].attributes?.remediation_note).toBe('Risk accepted by CISO.');
    expect(bundle.findings[1].attributes?.remediation_note).toBe('Not reachable from the internet.');
  });

  it('exports non-URL scopes with the other asset type and truncates oversized values to schema limits', () => {
    const longTitle = `A very long title ${'x'.repeat(700)}`;
    const longDescription = 'd'.repeat(10_000);
    const bundle = buildSecurityFindingsBundle({
      engagement: { ...engagement, scope: '10.0.0.0/24 and internal APIs' },
      findings: [makeFinding({ title: longTitle, description: longDescription, controlId: 'C'.repeat(200) })],
      generatedAt,
    });

    expect(validateSecurityFindingsBundle(bundle)).toEqual([]);
    expect(bundle.findings[0].asset).toEqual({ type: 'other', id: '10.0.0.0/24 and internal APIs', name: 'Customer Portal' });
    expect(bundle.findings[0].title.length).toBe(512);
    expect(bundle.findings[0].description!.length).toBe(8192);
    expect(bundle.findings[0].identifiers).toEqual({ cve: ['CVE-2026-12345'] });
    expect(bundle.findings[0].attributes?.control_id).toBe('C'.repeat(200));
  });

  it('rejects stored findings that cannot be represented instead of guessing', () => {
    expect(() => buildSecurityFindingsBundle({ engagement, findings: [makeFinding({ severity: 'Unknown' })], generatedAt }))
      .toThrow(SecurityFindingsExportError);
    expect(() => buildSecurityFindingsBundle({ engagement, findings: [makeFinding({ status: 'weird' })], generatedAt }))
      .toThrow(SecurityFindingsExportError);
    expect(() => buildSecurityFindingsBundle({ engagement, findings: [makeFinding({ title: '  ' })], generatedAt }))
      .toThrow(SecurityFindingsExportError);
    expect(() => buildSecurityFindingsBundle({
      engagement,
      findings: [makeFinding(), makeFinding({ id: 'finding-1' })],
      generatedAt,
    })).toThrow(/Duplicate finding id/);
  });
});
