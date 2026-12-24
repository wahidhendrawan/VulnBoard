/**
 * CVSS base-score support for VulnBoard remediation tracking.
 *
 * - CVSS v3.1 base score: calculated from the eight mandatory base metrics
 *   using the formula in the FIRST CVSS v3.1 specification.
 * - CVSS v4.0 base score: calculated from the eleven mandatory base metrics.
 *   The macro-vector lookup tables and severity-distance steps are derived
 *   from the FIRST/Red Hat CVSS v4.0 reference calculator at
 *   https://github.com/RedHatProductSecurity/cvss-v4-calculator, which is
 *   distributed under the BSD 2-Clause License:
 *
 *     Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
 *
 *     Redistribution and use in source and binary forms, with or without
 *     modification, are permitted provided that the following conditions are
 *     met:
 *
 *     1. Redistributions of source code must retain the above copyright
 *        notice, this list of conditions and the following disclaimer.
 *     2. Redistributions in binary form must reproduce the above copyright
 *        notice, this list of conditions and the following disclaimer in the
 *        documentation and/or other materials provided with the distribution.
 *
 *     THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 *     "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 *     LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 *     A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 *     HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 *     SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 *     LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 *     DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 *     THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 *     (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 *     OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Only base metrics are supported. Vectors that carry Threat or Environmental
 * metrics (E, CR, IR, AR, MAV, ...) are rejected instead of silently ignored,
 * because the calculated score would not match the full vector.
 */

export const CVSS_VERSIONS = ['3.1', '4.0'] as const;
export type CvssVersion = (typeof CVSS_VERSIONS)[number];

export type CvssSeverity = 'none' | 'low' | 'medium' | 'high' | 'critical';

export interface CvssAssessment {
  version: CvssVersion;
  /** Canonical vector with base metrics in specification order. */
  vector: string;
  baseScore: number;
  severity: CvssSeverity;
}

export class CvssError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CvssError';
  }
}

const BASE_METRICS: Record<CvssVersion, readonly string[]> = {
  '3.1': ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'],
  '4.0': ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'],
};

const METRIC_VALUES: Record<CvssVersion, Record<string, readonly string[]>> = {
  '3.1': {
    AV: ['N', 'A', 'L', 'P'],
    AC: ['L', 'H'],
    PR: ['N', 'L', 'H'],
    UI: ['N', 'R'],
    S: ['U', 'C'],
    C: ['H', 'L', 'N'],
    I: ['H', 'L', 'N'],
    A: ['H', 'L', 'N'],
  },
  '4.0': {
    AV: ['N', 'A', 'L', 'P'],
    AC: ['L', 'H'],
    AT: ['N', 'P'],
    PR: ['N', 'L', 'H'],
    UI: ['N', 'P', 'A'],
    VC: ['H', 'L', 'N'],
    VI: ['H', 'L', 'N'],
    VA: ['H', 'L', 'N'],
    SC: ['H', 'L', 'N'],
    SI: ['H', 'L', 'N'],
    SA: ['H', 'L', 'N'],
  },
};

function isCvssVersion(value: string): value is CvssVersion {
  return (CVSS_VERSIONS as readonly string[]).includes(value);
}

/** Map a CVSS base score to the CVSS v3.1/v4.0 qualitative severity rating. */
export function severityFromCvssScore(score: number): CvssSeverity {
  if (!Number.isFinite(score) || score < 0 || score > 10) {
    throw new CvssError('CVSS score must be a number between 0.0 and 10.0');
  }
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'none';
}

function parseVector(vector: string, version: CvssVersion): Record<string, string> {
  if (typeof vector !== 'string' || !vector.trim()) {
    throw new CvssError('CVSS vector must be a non-empty string');
  }
  const trimmed = vector.trim();
  const prefix = `CVSS:${version}/`;
  const upper = trimmed.toUpperCase();
  if (!upper.startsWith(prefix)) {
    const otherVersion = CVSS_VERSIONS.find((candidate) => candidate !== version && upper.startsWith(`CVSS:${candidate}/`));
    if (otherVersion) {
      throw new CvssError(`CVSS vector is version ${otherVersion} but cvssVersion is ${version}`);
    }
    throw new CvssError(`CVSS vector must start with ${prefix}`);
  }

  const body = trimmed.slice(prefix.length);
  if (!body) throw new CvssError('CVSS vector has no metrics');
  if (body.endsWith('/')) throw new CvssError('CVSS vector must not end with a trailing slash');

  const allowedMetrics = METRIC_VALUES[version];
  const parsed: Record<string, string> = {};
  for (const field of body.split('/')) {
    if (!field) throw new CvssError('CVSS vector contains an empty metric');
    const separator = field.indexOf(':');
    if (separator <= 0 || separator === field.length - 1 || field.indexOf(':', separator + 1) !== -1) {
      throw new CvssError(`Malformed CVSS vector field: ${field}`);
    }
    const metric = field.slice(0, separator).toUpperCase();
    const value = field.slice(separator + 1).toUpperCase();
    if (metric in parsed) throw new CvssError(`Duplicate CVSS metric: ${metric}`);
    const allowedValues = allowedMetrics[metric];
    if (!allowedValues) {
      throw new CvssError(
        `CVSS ${version} base scoring supports only base metrics (${BASE_METRICS[version].join(', ')}); metric "${metric}" is not supported`,
      );
    }
    if (!allowedValues.includes(value)) {
      throw new CvssError(`Invalid value for CVSS ${version} metric ${metric}: ${value} (expected ${allowedValues.join('/')})`);
    }
    parsed[metric] = value;
  }
  return parsed;
}

/**
 * Validate a base vector and return the canonical vector plus calculated score.
 * Threat/Environmental metrics are rejected with CvssError.
 */
export function assessCvss(version: CvssVersion, vector: string): CvssAssessment {
  if (!isCvssVersion(version)) throw new CvssError(`Unsupported CVSS version: ${String(version)}`);
  const metrics = parseVector(vector, version);
  const missing = BASE_METRICS[version].filter((metric) => !(metric in metrics));
  if (missing.length > 0) {
    throw new CvssError(`Missing mandatory CVSS ${version} metric(s): ${missing.join(', ')}`);
  }
  const canonical = `CVSS:${version}/${BASE_METRICS[version].map((metric) => `${metric}:${metrics[metric]}`).join('/')}`;
  const baseScore = version === '4.0'
    ? computeCvss4BaseScore(metrics as unknown as Cvss4BaseMetrics)
    : computeCvss31BaseScore(metrics as unknown as Cvss31BaseMetrics);
  return {
    version,
    vector: canonical,
    baseScore,
    severity: severityFromCvssScore(baseScore),
  };
}

/* ───────────────────────── CVSS v3.1 base score ───────────────────────── */

type Cvss31BaseMetrics = {
  AV: 'N' | 'A' | 'L' | 'P';
  AC: 'L' | 'H';
  PR: 'N' | 'L' | 'H';
  UI: 'N' | 'R';
  S: 'U' | 'C';
  C: 'H' | 'L' | 'N';
  I: 'H' | 'L' | 'N';
  A: 'H' | 'L' | 'N';
};

const AV_31 = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 } as const;
const AC_31 = { L: 0.77, H: 0.44 } as const;
const PR_31_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 } as const;
const PR_31_CHANGED = { N: 0.85, L: 0.68, H: 0.5 } as const;
const UI_31 = { N: 0.85, R: 0.62 } as const;
const CIA_31 = { H: 0.56, L: 0.22, N: 0 } as const;

/** Round up to one decimal place, as required by CVSS v3.1. */
function roundUp31(value: number): number {
  // toFixed(10) removes binary floating point noise before the ceiling.
  return Math.ceil(Number(value.toFixed(10)) * 10) / 10;
}

function computeCvss31BaseScore(metrics: Cvss31BaseMetrics): number {
  const scopeChanged = metrics.S === 'C';
  const confidentiality = CIA_31[metrics.C];
  const integrity = CIA_31[metrics.I];
  const availability = CIA_31[metrics.A];
  const iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  if (impact <= 0) return 0.0;
  const privilegesRequired = (scopeChanged ? PR_31_CHANGED : PR_31_UNCHANGED)[metrics.PR];
  const exploitability = 8.22 * AV_31[metrics.AV] * AC_31[metrics.AC] * privilegesRequired * UI_31[metrics.UI];
  const raw = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  return roundUp31(raw);
}

/* ───────────────────────── CVSS v4.0 base score ───────────────────────── */

type Cvss4BaseMetrics = {
  AV: 'N' | 'A' | 'L' | 'P';
  AC: 'L' | 'H';
  AT: 'N' | 'P';
  PR: 'N' | 'L' | 'H';
  UI: 'N' | 'P' | 'A';
  VC: 'H' | 'L' | 'N';
  VI: 'H' | 'L' | 'N';
  VA: 'H' | 'L' | 'N';
  SC: 'H' | 'L' | 'N';
  SI: 'H' | 'L' | 'N';
  SA: 'H' | 'L' | 'N';
};

// Base-only subset of the CVSS v4.0 macro-vector lookup table. A base score
// assumes the highest-severity defaults for the Threat and Environmental
// groups: E=Attacked (eq5=0) and CR/IR/AR=High (eq6=0; eq6 becomes 1 when
// eq3=2 because none of VC/VI/VA is High).
const CVSS4_LOOKUP: Record<string, number> = {
  '000000': 10, '000001': 9.9, '000010': 9.8, '000100': 10, '000101': 9.6, '000110': 9.3,
  '000200': 9.3, '000201': 9, '000210': 8.9, '001000': 9.8, '001001': 9.5, '001010': 9.5,
  '001100': 9.3, '001101': 9.2, '001110': 8.9, '001200': 8.8, '001201': 8, '001210': 7.8,
  '002001': 9.2, '002011': 8.2, '002101': 7.9, '002111': 6.9, '002201': 6.9, '002211': 5.5,
  '010000': 9.9, '010001': 9.7, '010010': 9.5, '010100': 9.5, '010101': 9.1, '010110': 9,
  '010200': 9.2, '010201': 8.1, '010210': 8.2, '011000': 9.5, '011001': 9.3, '011010': 9.2,
  '011100': 9.2, '011101': 8.2, '011110': 8, '011200': 8.4, '011201': 7, '011210': 7.1,
  '012001': 8.6, '012011': 7.5, '012101': 7.1, '012111': 5.2, '012201': 6.3, '012211': 2.9,
  '100000': 9.8, '100001': 9.5, '100010': 9.4, '100100': 9.4, '100101': 8.9, '100110': 8.6,
  '100200': 8.7, '100201': 7.5, '100210': 7.4, '101000': 9.4, '101001': 8.9, '101010': 8.8,
  '101100': 8.6, '101101': 7.6, '101110': 7.4, '101200': 7.2, '101201': 5.7, '101210': 5.7,
  '102001': 8.3, '102011': 7, '102101': 6.5, '102111': 5.8, '102201': 5.3, '102211': 2.1,
  '110000': 9.5, '110001': 9, '110010': 8.8, '110100': 9, '110101': 7.7, '110110': 7.5,
  '110200': 7.7, '110201': 6.6, '110210': 6.8, '111000': 8.9, '111001': 7.8, '111010': 7.6,
  '111100': 7.4, '111101': 5.9, '111110': 5.7, '111200': 6.1, '111201': 5.2, '111210': 5.7,
  '112001': 7.1, '112011': 5.9, '112101': 5.8, '112111': 2.6, '112201': 2.3, '112211': 1.3,
  '200000': 9.3, '200001': 8.7, '200010': 8.6, '200100': 8.6, '200101': 7.4, '200110': 7.4,
  '200200': 7, '200201': 5.4, '200210': 5.2, '201000': 8.5, '201001': 7.5, '201010': 7.4,
  '201100': 7.2, '201101': 5.7, '201110': 5.5, '201200': 5.3, '201201': 3.6, '201210': 3.4,
  '202001': 6.4, '202011': 5.1, '202101': 4.7, '202111': 2.1, '202201': 2.4, '202211': 0.9,
  '210000': 8.8, '210001': 7.5, '210010': 7.3, '210100': 7.3, '210101': 5.5, '210110': 5.9,
  '210200': 5.4, '210201': 4.3, '210210': 4.5, '211000': 7.5, '211001': 5.5, '211010': 5.8,
  '211100': 6.1, '211101': 5.1, '211110': 4.8, '211200': 4.6, '211201': 1.8, '211210': 1.7,
  '212001': 5.3, '212011': 2.4, '212101': 2.4, '212111': 1.2, '212201': 1, '212211': 0.3,
};

const CVSS4_MAX_COMPOSED = {
  eq1: {
    '0': ['AV:N/PR:N/UI:N/'],
    '1': ['AV:A/PR:N/UI:N/', 'AV:N/PR:L/UI:N/', 'AV:N/PR:N/UI:P/'],
    '2': ['AV:P/PR:N/UI:N/', 'AV:A/PR:L/UI:P/'],
  } as Record<string, string[]>,
  eq2: {
    '0': ['AC:L/AT:N/'],
    '1': ['AC:H/AT:N/', 'AC:L/AT:P/'],
  } as Record<string, string[]>,
  eq3: {
    '0': ['VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/'],
    '1': [
      'VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/',
      'VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/',
    ],
    '2': ['VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/'],
  } as Record<string, string[]>,
  eq4: {
    '0': ['SC:H/SI:S/SA:S/'],
    '1': ['SC:H/SI:H/SA:H/'],
    '2': ['SC:L/SI:L/SA:L/'],
  } as Record<string, string[]>,
  eq5: {
    '0': ['E:A/'],
  } as Record<string, string[]>,
};

const CVSS4_MAX_SEVERITY = {
  eq1: { '0': 1, '1': 4, '2': 5 },
  eq2: { '0': 1, '1': 2 },
  eq3eq6: {
    '0': { '0': 7, '1': 6 },
    '1': { '0': 8, '1': 8 },
    '2': { '1': 10 },
  } as Record<string, Record<string, number>>,
  eq4: { '0': 6, '1': 5, '2': 4 },
  eq5: { '0': 1, '1': 1, '2': 1 },
} as const;

const AV_40 = { N: 0.0, A: 0.1, L: 0.2, P: 0.3 } as const;
const PR_40 = { N: 0.0, L: 0.1, H: 0.2 } as const;
const UI_40 = { N: 0.0, P: 0.1, A: 0.2 } as const;
const AC_40 = { L: 0.0, H: 0.1 } as const;
const AT_40 = { N: 0.0, P: 0.1 } as const;
const VC_40 = { H: 0.0, L: 0.1, N: 0.2 } as const;
const VI_40 = { H: 0.0, L: 0.1, N: 0.2 } as const;
const VA_40 = { H: 0.0, L: 0.1, N: 0.2 } as const;
const SC_40 = { H: 0.1, L: 0.2, N: 0.3 } as const;
const SI_40 = { S: 0.0, H: 0.1, L: 0.2, N: 0.3 } as const;
const SA_40 = { S: 0.0, H: 0.1, L: 0.2, N: 0.3 } as const;
// Base scores assume CR/IR/AR=High, so eq6 is 0 whenever eq3 is 0 or 1.
const CR_40 = { H: 0.0, M: 0.1, L: 0.2 } as const;
const IR_40 = { H: 0.0, M: 0.1, L: 0.2 } as const;
const AR_40 = { H: 0.0, M: 0.1, L: 0.2 } as const;

function cvss4MacroVector(metrics: Cvss4BaseMetrics): string {
  let eq1: string;
  if (metrics.AV === 'N' && metrics.PR === 'N' && metrics.UI === 'N') {
    eq1 = '0';
  } else if (
    (metrics.AV === 'N' || metrics.PR === 'N' || metrics.UI === 'N')
    && metrics.AV !== 'P'
  ) {
    eq1 = '1';
  } else {
    eq1 = '2';
  }

  const eq2 = metrics.AC === 'L' && metrics.AT === 'N' ? '0' : '1';

  let eq3: string;
  if (metrics.VC === 'H' && metrics.VI === 'H') eq3 = '0';
  else if (metrics.VC === 'H' || metrics.VI === 'H' || metrics.VA === 'H') eq3 = '1';
  else eq3 = '2';

  const eq4 = metrics.SC === 'H' || metrics.SI === 'H' || metrics.SA === 'H' ? '1' : '2';

  // A base score assumes E=Attacked (eq5=0) and CR/IR/AR=High. With those
  // defaults eq6 is 0 unless none of VC/VI/VA is High (eq3=2), which forces
  // eq6=1.
  const eq5 = '0';
  const eq6 = eq3 === '2' ? '1' : '0';
  return `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
}

function metricsFromFragment(fragment: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const field of fragment.split('/')) {
    if (!field) continue;
    const separator = field.indexOf(':');
    result[field.slice(0, separator)] = field.slice(separator + 1);
  }
  return result;
}

function finalRounding40(value: number): number {
  return Math.round((value + 1e-6) * 10) / 10;
}

function computeCvss4BaseScore(metrics: Cvss4BaseMetrics): number {
  // With only base metrics every impact metric at None is defined as 0.0.
  if ([metrics.VC, metrics.VI, metrics.VA, metrics.SC, metrics.SI, metrics.SA].every((value) => value === 'N')) {
    return 0.0;
  }

  const macro = cvss4MacroVector(metrics);
  const value = CVSS4_LOOKUP[macro];
  if (value === undefined) {
    throw new CvssError(`No CVSS 4.0 base score exists for macro-vector ${macro}`);
  }

  const eq1 = Number(macro[0]);
  const eq2 = Number(macro[1]);
  const eq3 = Number(macro[2]);
  const eq4 = Number(macro[3]);
  const eq5 = Number(macro[4]);
  const eq6 = Number(macro[5]);

  const lookup = (key: string): number => CVSS4_LOOKUP[key] ?? Number.NaN;

  const eq1Next = String(eq1 + 1);
  const eq2Next = String(eq2 + 1);
  const scoreEq1Next = lookup(`${eq1Next}${eq2}${eq3}${eq4}${eq5}${eq6}`);
  const scoreEq2Next = lookup(`${eq1}${eq2Next}${eq3}${eq4}${eq5}${eq6}`);

  let scoreEq3Eq6Next: number;
  if (eq3 === 0 && eq6 === 0) {
    const left = lookup(`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`);
    const right = lookup(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`);
    scoreEq3Eq6Next = Math.max(left, right);
  } else if (eq3 === 1 && eq6 === 0) {
    scoreEq3Eq6Next = lookup(`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`);
  } else if (eq3 === 0 && eq6 === 1) {
    scoreEq3Eq6Next = lookup(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`);
  } else if (eq3 === 1 && eq6 === 1) {
    scoreEq3Eq6Next = lookup(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`);
  } else if (eq3 === 2 && eq6 === 1) {
    scoreEq3Eq6Next = lookup(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6 + 1}`);
  } else {
    scoreEq3Eq6Next = lookup(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`);
  }
  const scoreEq4Next = lookup(`${eq1}${eq2}${eq3}${eq4 + 1}${eq5}${eq6}`);
  const scoreEq5Next = lookup(`${eq1}${eq2}${eq3}${eq4}${eq5 + 1}${eq6}`);

  const eq1Maxes = CVSS4_MAX_COMPOSED.eq1[macro[0]] ?? [];
  const eq2Maxes = CVSS4_MAX_COMPOSED.eq2[macro[1]] ?? [];
  const eq3Eq6Maxes = CVSS4_MAX_COMPOSED.eq3[macro[2]] ?? [];
  const eq4Maxes = CVSS4_MAX_COMPOSED.eq4[macro[3]] ?? [];
  const eq5Maxes = CVSS4_MAX_COMPOSED.eq5[macro[4]] ?? [];

  const maxVectors: string[] = [];
  for (const eq1Max of eq1Maxes) {
    for (const eq2Max of eq2Maxes) {
      for (const eq3Max of eq3Eq6Maxes) {
        for (const eq4Max of eq4Maxes) {
          for (const eq5Max of eq5Maxes) {
            maxVectors.push(`${eq1Max}${eq2Max}${eq3Max}${eq4Max}${eq5Max}`);
          }
        }
      }
    }
  }

  const metricLevels: Record<string, Record<string, number>> = {
    AV: AV_40, PR: PR_40, UI: UI_40, AC: AC_40, AT: AT_40,
    VC: VC_40, VI: VI_40, VA: VA_40, SC: SC_40, SI: SI_40, SA: SA_40,
    CR: CR_40, IR: IR_40, AR: AR_40,
  };

  let chosen: Record<string, string> | undefined;
  for (const maxVector of maxVectors) {
    const candidate = metricsFromFragment(maxVector);
    const distances: number[] = [];
    for (const metric of Object.keys(metricLevels)) {
      const actual = metric === 'CR' || metric === 'IR' || metric === 'AR'
        ? 'H'
        : (metrics as unknown as Record<string, string>)[metric];
      const maximum = candidate[metric];
      const levels = metricLevels[metric];
      if (actual === undefined || maximum === undefined || levels[actual] === undefined || levels[maximum] === undefined) {
        distances.push(Number.NaN);
        continue;
      }
      distances.push(levels[actual] - levels[maximum]);
    }
    if (distances.every((distance) => Number.isFinite(distance) && distance >= 0)) {
      chosen = candidate;
      break;
    }
  }
  if (!chosen) {
    throw new CvssError(`Unable to resolve severity distances for CVSS 4.0 macro-vector ${macro}`);
  }

  const actual = {
    ...metrics,
    CR: 'H',
    IR: 'H',
    AR: 'H',
  } as Record<string, string>;
  const distance = (metric: string): number => metricLevels[metric][actual[metric]] - metricLevels[metric][chosen![metric]];

  const distanceEq1 = distance('AV') + distance('PR') + distance('UI');
  const distanceEq2 = distance('AC') + distance('AT');
  const distanceEq3Eq6 = distance('VC') + distance('VI') + distance('VA') + distance('CR') + distance('IR') + distance('AR');
  const distanceEq4 = distance('SC') + distance('SI') + distance('SA');

  const step = 0.1;
  const maxSeverityEq1 = CVSS4_MAX_SEVERITY.eq1[macro[0] as '0' | '1' | '2'] * step;
  const maxSeverityEq2 = CVSS4_MAX_SEVERITY.eq2[macro[1] as '0' | '1'] * step;
  const maxSeverityEq3Eq6 = CVSS4_MAX_SEVERITY.eq3eq6[macro[2]][macro[5]] * step;
  const maxSeverityEq4 = CVSS4_MAX_SEVERITY.eq4[macro[3] as '0' | '2' | '1'] * step;

  let existingLower = 0;
  let normalizedEq1 = 0;
  let normalizedEq2 = 0;
  let normalizedEq3Eq6 = 0;
  let normalizedEq4 = 0;
  let normalizedEq5 = 0;

  const availableEq1 = value - scoreEq1Next;
  if (Number.isFinite(availableEq1) && availableEq1 >= 0) {
    existingLower += 1;
    normalizedEq1 = availableEq1 * (distanceEq1 / maxSeverityEq1);
  }
  const availableEq2 = value - scoreEq2Next;
  if (Number.isFinite(availableEq2) && availableEq2 >= 0) {
    existingLower += 1;
    normalizedEq2 = availableEq2 * (distanceEq2 / maxSeverityEq2);
  }
  const availableEq3Eq6 = value - scoreEq3Eq6Next;
  if (Number.isFinite(availableEq3Eq6) && availableEq3Eq6 >= 0) {
    existingLower += 1;
    normalizedEq3Eq6 = availableEq3Eq6 * (distanceEq3Eq6 / maxSeverityEq3Eq6);
  }
  const availableEq4 = value - scoreEq4Next;
  if (Number.isFinite(availableEq4) && availableEq4 >= 0) {
    existingLower += 1;
    normalizedEq4 = availableEq4 * (distanceEq4 / maxSeverityEq4);
  }
  const availableEq5 = value - scoreEq5Next;
  if (Number.isFinite(availableEq5) && availableEq5 >= 0) {
    existingLower += 1;
    // eq5 contributes no severity distance when only base metrics are supplied.
    normalizedEq5 = 0;
  }

  const meanDistance = existingLower === 0
    ? 0
    : (normalizedEq1 + normalizedEq2 + normalizedEq3Eq6 + normalizedEq4 + normalizedEq5) / existingLower;

  let score = value - meanDistance;
  score = Math.max(0, Math.min(10, score));
  return finalRounding40(score);
}
