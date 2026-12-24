import { buildThreatIntelSnapshot, ThreatIntelFormatError } from './threatIntel';

const EPSS_CSV = `#model_version:v2026.12.01,score_date:2026-12-23T00:00:00+0000
cve,epss,percentile,date
CVE-2026-1111,0.42,0.91,2026-12-23
CVE-2026-2222,0.00042,0.013,2026-12-23
cve-2026-3333,0.8,0.99,2026-12-23
`;

const KEV_JSON = JSON.stringify({
  title: 'CISA Known Exploited Vulnerabilities Catalog',
  vulnerabilities: [
    {
      cveID: 'CVE-2026-1111',
      vendorProject: 'Acme',
      product: 'Portal',
      vulnerabilityName: 'SQL Injection',
      dateAdded: '2026-12-01',
      dueDate: '2026-12-22',
      knownRansomwareCampaignUse: 'Known',
      notes: 'ignored by the snapshot',
    },
    {
      cveID: 'CVE-2026-9999',
      vendorProject: 'Example',
      product: 'Gateway',
      dueDate: '2026-12-30',
      knownRansomwareCampaignUse: 'Unknown',
    },
  ],
});

describe('threat-intel snapshot builder', () => {
  it('normalizes FIRST EPSS CSV rows (comments, header order, CVE casing)', () => {
    const snapshot = buildThreatIntelSnapshot({ epssCsv: EPSS_CSV });
    expect(snapshot).toEqual({
      epss: [
        { cve: 'CVE-2026-1111', score: 0.42, percentile: 0.91, updatedAt: '2026-12-23' },
        { cve: 'CVE-2026-2222', score: 0.00042, percentile: 0.013, updatedAt: '2026-12-23' },
        { cve: 'CVE-2026-3333', score: 0.8, percentile: 0.99, updatedAt: '2026-12-23' },
      ],
      kev: [],
    });
  });

  it('normalizes a CISA KEV catalog and keeps only the fields the API accepts', () => {
    const snapshot = buildThreatIntelSnapshot({ kevJson: KEV_JSON });
    expect(snapshot).toEqual({
      epss: [],
      kev: [
        { cve: 'CVE-2026-1111', dueDate: '2026-12-22', ransomware: true },
        { cve: 'CVE-2026-9999', dueDate: '2026-12-30', ransomware: false },
      ],
    });
  });

  it('accepts a bare KEV array and combines both feeds', () => {
    const snapshot = buildThreatIntelSnapshot({
      epssCsv: EPSS_CSV,
      kevJson: JSON.stringify([{ cve: 'CVE-2026-1111', dueDate: '2026-12-22', ransomware: true }]),
    });
    expect(snapshot.epss).toHaveLength(3);
    expect(snapshot.kev).toEqual([{ cve: 'CVE-2026-1111', dueDate: '2026-12-22', ransomware: true }]);
  });

  it('parses reordered EPSS columns and tolerates missing date values', () => {
    const snapshot = buildThreatIntelSnapshot({
      epssCsv: 'percentile,date,cve,epss\n0.5,,CVE-2026-4444,0.2\n',
    });
    expect(snapshot.epss).toEqual([{ cve: 'CVE-2026-4444', score: 0.2, percentile: 0.5 }]);
  });

  it('rejects malformed feeds with actionable errors', () => {
    expect(() => buildThreatIntelSnapshot({ epssCsv: 'cve,epss,percentile\nCVE-2026-1111,1.5,0.9\n' })).toThrow(/EPSS score must be between 0 and 1/);
    expect(() => buildThreatIntelSnapshot({ epssCsv: 'cve,epss,percentile\nnot-a-cve,0.2,0.5\n' })).toThrow(/invalid CVE id/);
    expect(() => buildThreatIntelSnapshot({ epssCsv: 'foo,bar\n1,2\n' })).toThrow(/must contain cve/);
    expect(() => buildThreatIntelSnapshot({ kevJson: '{bad json' })).toThrow(/not valid JSON/);
    expect(() => buildThreatIntelSnapshot({ kevJson: '{"foo":[]}' })).toThrow(/must be an array or an object with a "vulnerabilities" array/);
    expect(() => buildThreatIntelSnapshot({ kevJson: '{"vulnerabilities":[{"cveID":"CVE-2026-1111","dueDate":"tomorrow"}]}' })).toThrow(ThreatIntelFormatError);
    expect(() => buildThreatIntelSnapshot({ epssCsv: '# empty\n' })).toThrow(/No EPSS or KEV entries found/);
  });
});
