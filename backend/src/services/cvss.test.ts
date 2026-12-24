import { assessCvss, CvssError, severityFromCvssScore } from './cvss';

describe('CVSS v4.0 base scoring', () => {
  it('calculates scores for vectors with and without subsequent-system impact', () => {
    expect(assessCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toMatchObject({
      version: '4.0',
      baseScore: 9.3,
      severity: 'critical',
    });
    expect(assessCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H')).toMatchObject({
      baseScore: 10,
      severity: 'critical',
    });
    expect(assessCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toMatchObject({
      baseScore: 8.7,
      severity: 'high',
    });
    expect(assessCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N').vector).toBe(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    );
  });

  it('returns 0.0 when every impact metric is None', () => {
    expect(assessCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N')).toMatchObject({
      baseScore: 0,
      severity: 'none',
    });
  });

  it('canonicalises metric order and case', () => {
    const assessment = assessCvss(
      '4.0',
      'cvss:4.0/sa:n/sc:n/si:n/va:h/vi:h/vc:h/ui:n/pr:n/at:n/ac:l/av:n',
    );
    expect(assessment.baseScore).toBe(9.3);
    expect(assessment.vector).toBe('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
  });

  it('rejects missing, malformed, duplicate and non-base metrics', () => {
    expect(() => assessCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N')).toThrow(
      /Missing mandatory CVSS 4\.0 metric\(s\): SA/,
    );
    expect(() => assessCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/')).toThrow(/trailing slash/);
    expect(() => assessCvss('4.0', 'CVSS:4.0/AV:N/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toThrow(/Duplicate/);
    expect(() => assessCvss('4.0', 'CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toThrow(/Invalid value/);
    expect(() => assessCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A')).toThrow(
      /only base metrics/,
    );
    expect(() => assessCvss('4.0', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toThrow(/version 3\.1/);
    expect(() => assessCvss('4.0', 'AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toThrow(/must start with CVSS:4\.0/);
  });
});

describe('CVSS v3.1 base scoring', () => {
  it('calculates scores for unchanged and changed scope', () => {
    expect(assessCvss('3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toMatchObject({
      version: '3.1',
      baseScore: 9.8,
      severity: 'critical',
    });
    expect(assessCvss('3.1', 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')).toMatchObject({
      baseScore: 8.8,
      severity: 'high',
    });
    expect(assessCvss('3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')).toMatchObject({
      baseScore: 6.1,
      severity: 'medium',
    });
  });

  it('returns 0.0 when impact is zero and rejects non-base metrics', () => {
    expect(assessCvss('3.1', 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N')).toMatchObject({
      baseScore: 0,
      severity: 'none',
    });
    expect(() => assessCvss('3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P')).toThrow(/only base metrics/);
    expect(() => assessCvss('3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H')).toThrow(/Missing mandatory/);
  });
});

describe('CVSS severity bands', () => {
  it.each([
    [0, 'none'],
    [0.1, 'low'],
    [3.9, 'low'],
    [4.0, 'medium'],
    [6.9, 'medium'],
    [7.0, 'high'],
    [8.9, 'high'],
    [9.0, 'critical'],
    [10, 'critical'],
  ] as const)('maps %s to %s', (score, severity) => {
    expect(severityFromCvssScore(score)).toBe(severity);
  });

  it('rejects out-of-range scores', () => {
    expect(() => severityFromCvssScore(-0.1)).toThrow(CvssError);
    expect(() => severityFromCvssScore(10.1)).toThrow(CvssError);
    expect(() => severityFromCvssScore(Number.NaN)).toThrow(CvssError);
  });
});
